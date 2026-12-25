package runtimeconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	flags_pkg "github.com/komari-monitor/komari-agent/cmd/flags"
	"github.com/komari-monitor/komari-agent/core/statelock"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	minimumReportInterval = time.Second
	maximumReportInterval = 5 * time.Minute
)

// Snapshot is an immutable, transport-neutral view of the settings that may be
// changed online. Slice fields are copied whenever a snapshot crosses the API.
type Snapshot struct {
	Revision             uint64        `json:"revision"`
	MemoryIncludeCache   bool          `json:"memory_include_cache"`
	EnableGPU            bool          `json:"enable_gpu"`
	WindowsGPUEnabled    *bool         `json:"windows_gpu_enabled,omitempty"`
	DetailedGPU          bool          `json:"detailed_gpu"`
	IncludeNics          []string      `json:"include_nics,omitempty"`
	ExcludeNics          []string      `json:"exclude_nics,omitempty"`
	IncludeMountpoints   []string      `json:"include_mountpoints,omitempty"`
	ReportInterval       time.Duration `json:"report_interval"`
	TrafficResetDay      uint32        `json:"traffic_reset_day"`
	RemoteControlEnabled bool          `json:"remote_control_enabled"`
	GetIPAddrFromNIC     bool          `json:"get_ip_addr_from_nic"`
}

type persistedState struct {
	Receipts [][]byte  `json:"receipts,omitempty"`
	Current  Snapshot  `json:"current"`
	Previous *Snapshot `json:"previous,omitempty"`
}

type Store struct {
	mu       sync.Mutex
	path     string
	current  atomic.Pointer[Snapshot]
	previous *Snapshot
	receipts [][]byte
}

var active atomic.Pointer[Store]

func FromFlags(config *flags_pkg.Config) Snapshot {
	interval := time.Duration(config.Interval * float64(time.Second))
	if interval == 0 {
		interval = 3 * time.Second
	}
	// In zero-trust enrollment, remote control defaults to disabled until authorized.
	// Legacy mode with explicit static token and no disable flags defaults to true for backwards compatibility.
	remoteControl := false
	if config.Token != "" && !config.DisableRemoteControl {
		remoteControl = true
	}
	return Snapshot{
		MemoryIncludeCache:   config.MemoryIncludeCache,
		EnableGPU:            config.EnableGPU,
		DetailedGPU:          config.DetailedGPU,
		IncludeNics:          split(config.IncludeNics, ","),
		ExcludeNics:          split(config.ExcludeNics, ","),
		IncludeMountpoints:   split(config.IncludeMountpoints, ";"),
		ReportInterval:       interval,
		TrafficResetDay:      uint32(max(config.MonthRotate, 0)),
		RemoteControlEnabled: remoteControl,
		GetIPAddrFromNIC:     config.GetIpAddrFromNic,
	}
}

func DefaultStatePath() string {
	dir, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(dir) == "" {
		return ".komari-runtime-config.json"
	}
	return filepath.Join(dir, "komari-agent", "runtime-config.json")
}

func New(initial Snapshot, path string) (*Store, error) {
	if path == "" {
		path = DefaultStatePath()
	}
	if err := validate(initial); err != nil {
		return nil, err
	}
	s := &Store{path: path}
	s.current.Store(clone(&initial))
	if err := s.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load runtime config: %w", err)
	}
	return s, nil
}

func ActiveStoreForInspection() *Store { return active.Load() }

func SetActive(store *Store) { active.Store(store) }

func Current() Snapshot { return EffectiveForMode(processMode()).Runtime }
func RemoteControlEnabled() bool {
	return EffectiveForMode(processMode()).Privileged.RemoteControlEnabled
}

func (s *Store) Current() Snapshot { return *clone(s.current.Load()) }

func (s *Store) Previous() (Snapshot, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.previous == nil {
		return Snapshot{}, false
	}
	return *clone(s.previous), true
}

func (s *Store) Apply(desired *configv1.DesiredConfig) (Snapshot, error) {
	return s.ApplyWithReceipt(desired, nil)
}
func (s *Store) ApplyWithReceipt(desired *configv1.DesiredConfig, receipt []byte) (Snapshot, error) {
	if desired == nil || desired.Runtime == nil {
		return s.Current(), errors.New("desired runtime config is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	current := s.current.Load()
	if desired.Revision == 0 {
		return *clone(current), errors.New("config revision must be greater than zero")
	}
	if desired.Revision < current.Revision {
		return *clone(current), fmt.Errorf("stale config revision %d; applied revision is %d", desired.Revision, current.Revision)
	}
	if len(receipt) > 0 && len(s.receipts) >= 1024 {
		return *clone(current), errors.New("runtime receipt outbox is full")
	}

	next, err := fromProto(*current, desired.Revision, desired.Runtime)
	if err != nil {
		return *clone(current), err
	}
	if desired.Revision == current.Revision {
		if !reflect.DeepEqual(clone(&next), clone(current)) {
			return *clone(current), errors.New("same runtime revision has different content")
		}
		if len(receipt) == 0 {
			return *clone(current), nil
		}
		receipts := append(clonePayloads(s.receipts), append([]byte(nil), receipt...))
		if err := s.persist(persistedState{Current: *current, Previous: s.previous, Receipts: receipts}); err != nil {
			return *clone(current), err
		}
		s.receipts = receipts
		return *clone(current), nil
	}
	previous := clone(current)
	receipts := clonePayloads(s.receipts)
	if len(receipt) > 0 {
		receipts = append(receipts, append([]byte(nil), receipt...))
	}
	if err := s.persist(persistedState{Current: next, Previous: previous, Receipts: receipts}); err != nil {
		return *clone(current), err
	}
	s.previous = previous
	s.receipts = receipts
	s.current.Store(clone(&next))
	return *clone(&next), nil
}

func (s *Store) Rollback() (Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.previous == nil {
		return *clone(s.current.Load()), errors.New("no previous runtime config snapshot")
	}
	current := clone(s.current.Load())
	rolledBack := clone(s.previous)
	if err := s.persist(persistedState{Current: *rolledBack, Previous: current, Receipts: s.receipts}); err != nil {
		return *current, err
	}
	s.previous = current
	s.current.Store(rolledBack)
	return *clone(rolledBack), nil
}

func (s *Store) load() error {
	loadBytes := func(data []byte) (persistedState, error) {
		var state persistedState
		if err := json.Unmarshal(data, &state); err != nil {
			return persistedState{}, err
		}
		if err := validate(state.Current); err != nil {
			return persistedState{}, err
		}
		return state, nil
	}
	data, err := os.ReadFile(s.path)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		return err
	}
	var state persistedState
	var primaryErr error
	if err != nil {
		primaryErr = err
	} else {
		state, primaryErr = loadBytes(data)
	}
	if primaryErr != nil {
		bakPath := s.path + ".bak"
		bakData, bakErr := os.ReadFile(bakPath)
		if bakErr != nil {
			return primaryErr
		}
		bakState, bakErr := loadBytes(bakData)
		if bakErr != nil {
			return primaryErr
		}
		log.Printf("runtime config %s was unreadable (%v); recovered from backup %s", s.path, primaryErr, bakPath)
		s.current.Store(clone(&bakState.Current))
		s.previous = clone(bakState.Previous)
		s.receipts = clonePayloads(bakState.Receipts)
		if healErr := s.persist(bakState); healErr != nil {
			log.Printf("failed to rewrite recovered runtime config %s: %v", s.path, healErr)
		}
		return nil
	}
	s.current.Store(clone(&state.Current))
	s.previous = clone(state.Previous)
	s.receipts = clonePayloads(state.Receipts)
	return nil
}

func (s *Store) persist(state persistedState) error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("create runtime config directory: %w", err)
	}
	data, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".runtime-config-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if existing, err := os.ReadFile(s.path); err == nil {
		var prev persistedState
		if json.Unmarshal(existing, &prev) == nil && validate(prev.Current) == nil {
			if err := writeBackup(s.path+".bak", existing); err != nil {
				return fmt.Errorf("backup runtime config: %w", err)
			}
		} else {
			log.Printf("skipping backup update because existing runtime config %s is invalid", s.path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read runtime config for backup: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	return statelock.SyncDirectory(filepath.Dir(s.path))
}

func writeBackup(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".runtime-backup-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func fromProto(base Snapshot, revision uint64, value *configv1.RuntimeConfig) (Snapshot, error) {
	if len(value.ProtoReflect().GetUnknown()) != 0 {
		return Snapshot{}, errors.New("unknown runtime config fields")
	}
	var unsupported bool
	value.ProtoReflect().Range(func(f protoreflect.FieldDescriptor, _ protoreflect.Value) bool {
		switch f.Number() {
		case 1, 3, 4, 5, 6, 7, 8, 19:
		case 2:
			if runtime.GOOS != "windows" {
				unsupported = true
			}
		default:
			unsupported = true
		}
		return true
	})
	if unsupported {
		return Snapshot{}, errors.New("runtime config contains unsupported fields; applied revision unchanged")
	}
	result := *clone(&base)
	result.Revision = revision
	if value.MemoryIncludeCache != nil {
		result.MemoryIncludeCache = *value.MemoryIncludeCache
	}
	if value.EnableGpu != nil {
		enabled := value.GetEnableGpu()
		result.WindowsGPUEnabled = &enabled
	}
	if value.DetailedGpu != nil {
		result.DetailedGPU = *value.DetailedGpu
	}
	// Repeated fields are full replacements; the server always sends an entire desired snapshot.
	result.IncludeNics = clean(value.IncludeNics)
	result.ExcludeNics = clean(value.ExcludeNics)
	result.IncludeMountpoints = clean(value.IncludeMountpoints)
	if value.TrafficResetDay != nil {
		result.TrafficResetDay = *value.TrafficResetDay
	}
	if value.GetIpAddrFromNic != nil {
		result.GetIPAddrFromNIC = *value.GetIpAddrFromNic
	}
	if value.RemoteControlEnabled != nil {
		return Snapshot{}, errors.New("remote control is install-only and requires reinstalling the Agent")
	}
	if value.ReportInterval != nil {
		if err := value.ReportInterval.CheckValid(); err != nil {
			return Snapshot{}, fmt.Errorf("invalid report interval: %w", err)
		}
		result.ReportInterval = value.ReportInterval.AsDuration()
	}
	if err := validate(result); err != nil {
		return Snapshot{}, err
	}
	return result, nil
}

func validate(value Snapshot) error {
	if value.ReportInterval < minimumReportInterval || value.ReportInterval > maximumReportInterval {
		return fmt.Errorf("report interval must be between %s and %s", minimumReportInterval, maximumReportInterval)
	}
	if value.TrafficResetDay > 31 {
		return errors.New("traffic reset day must be between 0 and 31")
	}
	// Collection is masked by the platform's effective GPU switch.
	for name, values := range map[string][]string{
		"include_nics": value.IncludeNics, "exclude_nics": value.ExcludeNics, "include_mountpoints": value.IncludeMountpoints,
	} {
		if len(values) > 128 {
			return fmt.Errorf("%s contains more than 128 entries", name)
		}
		for _, item := range values {
			if len(item) > 512 {
				return fmt.Errorf("%s entry is too long", name)
			}
		}
	}
	return nil
}

func split(value, separator string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	return clean(strings.Split(value, separator))
}

func clean(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func clone(value *Snapshot) *Snapshot {
	if value == nil {
		return nil
	}
	result := *value
	if value.WindowsGPUEnabled != nil {
		enabled := *value.WindowsGPUEnabled
		result.WindowsGPUEnabled = &enabled
	}
	result.IncludeNics = append([]string(nil), value.IncludeNics...)
	result.ExcludeNics = append([]string(nil), value.ExcludeNics...)
	result.IncludeMountpoints = append([]string(nil), value.IncludeMountpoints...)
	return &result
}
