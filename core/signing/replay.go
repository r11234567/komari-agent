package signing

// Replay protection.
//
// A signature proves who composed an instruction, not how many times it may be
// obeyed. Without a record of what has already been accepted, anyone able to
// observe one valid instruction could send it again: a "roll back" or "enable
// remote control" captured once would stay usable for as long as its expiry
// allowed.
//
// The record is persisted because an Agent restart must not reopen that
// window. Keeping nonces only in memory would make a replay succeed simply by
// waiting for the process to restart, which an attacker who can send
// instructions can often arrange.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari-agent/core/statelock"
)

const (
	fileMode      = 0o600
	directoryMode = 0o700
	// maximumEntries bounds admission without evicting any live nonce.
	maximumEntries = 4096
)

// ReplayGuard remembers which instruction nonces have been accepted.
type ReplayGuard struct {
	mu       sync.Mutex
	path     string
	entries  map[string]time.Time
	loaded   bool
	lastInfo os.FileInfo
}

// NewReplayGuard opens the persisted nonce record.
func NewReplayGuard(path string) *ReplayGuard {
	if strings.TrimSpace(path) == "" {
		path = DefaultReplayPath()
	}
	return &ReplayGuard{path: path, entries: make(map[string]time.Time)}
}

// DefaultReplayPath sits beside the other Agent state files.
func DefaultReplayPath() string {
	directory, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(directory) == "" {
		return ".komari-nonces.json"
	}
	return filepath.Join(directory, "komari-agent", "nonces.json")
}

// Consume records a nonce, rejecting one that was already used.
//
// expiresAt is the signed expiry, before the clock-skew allowance. Remembering it for
// exactly as long as the instruction is valid is what makes the record
// bounded: once the instruction would be refused for being expired anyway,
// forgetting the nonce costs nothing.
func (g *ReplayGuard) Consume(nonce string, expiresAt time.Time) error {
	return g.consume(nonce, expiresAt, time.Now())
}

func (g *ReplayGuard) acquireFileLock() (func(), error) {
	lockPath := g.path + ".lock"
	deadline := time.Now().Add(2 * time.Second)
	for {
		release, err := statelock.Acquire(lockPath)
		if err == nil {
			return release, nil
		}
		if !time.Now().Before(deadline) {
			return nil, err
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (g *ReplayGuard) consume(nonce string, expiresAt, now time.Time) error {
	trimmed := strings.TrimSpace(nonce)
	if trimmed == "" {
		return errors.New("the instruction carries no nonce")
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	release, err := g.acquireFileLock()
	if err != nil {
		return fmt.Errorf("replay protection is unavailable: %w", err)
	}
	defer release()

	if err := g.load(); err != nil {
		// A record that cannot be read is treated as fatal rather than empty.
		// Continuing would silently disable replay protection, which is worse
		// than refusing one instruction and saying why.
		return fmt.Errorf("replay protection is unavailable: %w", err)
	}
	g.pruneLocked(now)

	if _, seen := g.entries[trimmed]; seen {
		return errors.New("this instruction was already carried out; refusing to repeat it")
	}
	if expiresAt.IsZero() {
		return errors.New("the instruction has no expiry, so its nonce could not be retired")
	}
	if now.After(expiresAt.Add(maximumClockSkew)) {
		return errors.New("the instruction is no longer within its validity window")
	}
	if len(g.entries) >= maximumEntries {
		return errors.New("the instruction nonce store is full; wait for outstanding instructions to expire")
	}
	g.entries[trimmed] = expiresAt

	// Persisting before returning is what makes the guarantee survive a crash.
	// Accepting the instruction first and writing afterwards would leave a
	// window in which the same nonce is accepted twice.
	if err := g.persistLocked(); err != nil {
		delete(g.entries, trimmed)
		return fmt.Errorf("could not record the instruction nonce: %w", err)
	}
	return nil
}

// Seen reports whether a nonce is already recorded, without consuming it.
func (g *ReplayGuard) Seen(nonce string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	release, err := g.acquireFileLock()
	if err != nil {
		return true
	}
	defer release()
	if err := g.load(); err != nil {
		// Unable to tell, so report the safer answer.
		return true
	}
	g.pruneLocked(time.Now())
	_, seen := g.entries[strings.TrimSpace(nonce)]
	return seen
}

func (g *ReplayGuard) recoverFromBackupLocked(primaryErr error) error {
	// Fall back to validated backup only; if both primary and backup are
	// unreadable/missing/corrupt, stay fail-closed.
	bakData, bakErr := os.ReadFile(g.path + ".bak")
	if bakErr != nil {
		return primaryErr
	}
	var bakStored map[string]time.Time
	if json.Unmarshal(bakData, &bakStored) != nil {
		return primaryErr
	}
	if bakStored == nil {
		bakStored = make(map[string]time.Time)
	}
	if healErr := g.writeAtomicLocked(g.path, bakData); healErr != nil {
		return healErr
	}
	g.entries = bakStored
	g.loaded = true
	if healedInfo, err := os.Stat(g.path); err == nil {
		g.lastInfo = healedInfo
	}
	return nil
}

func (g *ReplayGuard) load() error {
	info, statErr := os.Stat(g.path)
	if statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			if !g.loaded {
				bakData, bakErr := os.ReadFile(g.path + ".bak")
				if bakErr == nil {
					var bakStored map[string]time.Time
					if err := json.Unmarshal(bakData, &bakStored); err != nil {
						return err
					}
					if bakStored == nil {
						bakStored = make(map[string]time.Time)
					}
					if healErr := g.writeAtomicLocked(g.path, bakData); healErr != nil {
						return healErr
					}
					g.entries = bakStored
					g.loaded = true
					if healedInfo, err := os.Stat(g.path); err == nil {
						g.lastInfo = healedInfo
					}
					return nil
				}
				if !errors.Is(bakErr, os.ErrNotExist) {
					return bakErr
				}
				g.entries = make(map[string]time.Time)
				g.loaded = true
				g.lastInfo = nil
			}
			return nil
		}
		return statErr
	}
	if g.loaded && g.lastInfo != nil && os.SameFile(g.lastInfo, info) && info.ModTime().Equal(g.lastInfo.ModTime()) && info.Size() == g.lastInfo.Size() {
		return nil
	}
	data, err := os.ReadFile(g.path)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			log.Printf("WARNING: replay guard failing closed on permission error for %s: %v", g.path, err)
			return err
		}
		return g.recoverFromBackupLocked(err)
	}
	var stored map[string]time.Time
	if err := json.Unmarshal(data, &stored); err != nil {
		return g.recoverFromBackupLocked(err)
	}
	if stored == nil {
		stored = make(map[string]time.Time)
	}
	g.entries = stored
	g.loaded = true
	g.lastInfo = info
	return nil
}

func (g *ReplayGuard) pruneLocked(now time.Time) {
	for nonce, expiry := range g.entries {
		if now.After(expiry.Add(maximumClockSkew)) {
			delete(g.entries, nonce)
		}
	}
}

func (g *ReplayGuard) writeAtomicLocked(path string, data []byte) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, directoryMode); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(directory, ".komari-nonces-*")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(fileMode); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Sync(); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	return statelock.SyncDirectory(directory)
}

func (g *ReplayGuard) persistLocked() error {
	data, err := json.Marshal(g.entries)
	if err != nil {
		return err
	}
	if existing, err := os.ReadFile(g.path); err == nil {
		var prev map[string]time.Time
		if json.Unmarshal(existing, &prev) == nil {
			if err := g.writeAtomicLocked(g.path+".bak", existing); err != nil {
				return err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := g.writeAtomicLocked(g.path, data); err != nil {
		return err
	}
	if err := g.writeAtomicLocked(g.path+".bak", data); err != nil {
		return err
	}
	if info, err := os.Stat(g.path); err == nil {
		g.lastInfo = info
	}
	return nil
}
