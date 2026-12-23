//go:build linux

package cmd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/komari-monitor/komari-agent/core/hostops"
)

var (
	serviceRegistryDir       = hostops.Registry
	defaultServiceConfigPath = "/usr/lib/komari/komari-agent/service-config.json"
)

func setServiceDiscoveryPathsForTest(registryDir, fallbackPath string) func() {
	origRegistry := serviceRegistryDir
	origFallback := defaultServiceConfigPath
	serviceRegistryDir = registryDir
	defaultServiceConfigPath = fallbackPath
	return func() {
		serviceRegistryDir = origRegistry
		defaultServiceConfigPath = origFallback
	}
}

func isAuxiliaryRegistryFile(name string) bool {
	for _, suffix := range []string{".policy.json", ".trust.json", ".migration-bootstrap.json", ".ipqa-snapshot.json"} {
		if strings.HasSuffix(name, suffix) {
			return true
		}
	}
	return false
}

// discoverRegisteredServiceManifest locates an installed service manifest when
// an operator runs a standalone/downloaded binary (e.g., komari-agent-latest)
// outside the service directory without passing --service-manifest.
func discoverRegisteredServiceManifest(explicitCredentials bool) (*serviceConfig, error) {
	entries, err := os.ReadDir(serviceRegistryDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") || isAuxiliaryRegistryFile(name) {
			continue
		}
		names = append(names, name)
	}
	sort.Strings(names)

	var found []*hostops.Manifest
	for _, name := range names {
		path := filepath.Join(serviceRegistryDir, name)
		manifest, readErr := hostops.ReadManifest(path)
		if readErr != nil || manifest.ServiceName == "" || manifest.CredentialsFile == "" {
			continue
		}
		found = append(found, manifest)
	}
	switch len(found) {
	case 1:
		cfg := serviceConfig(*found[0])
		return &cfg, nil
	default:
		if len(found) > 1 {
			if explicitCredentials {
				return nil, nil
			}
			paths := make([]string, 0, len(found))
			for _, m := range found {
				paths = append(paths, m.ManifestPath)
			}
			return nil, fmt.Errorf("multiple installed services found (%s); specify --service-manifest <path>, --credentials-file <path>, or --standalone", strings.Join(paths, ", "))
		}
	}
	if defaultServiceConfigPath != "" {
		manifest, readErr := hostops.ReadManifest(defaultServiceConfigPath)
		if readErr == nil && manifest.CredentialsFile != "" {
			cfg := serviceConfig(*manifest)
			return &cfg, nil
		}
	}
	return nil, nil
}

func diagnoseMissingManifest(executable string) error {
	if os.Getppid() == 1 && os.Getenv("INVOCATION_ID") != "" {
		return fmt.Errorf("installed systemd service has no manifest; run komari-host migrate --service <service> --legacy-disable preserve")
	}
	for _, dir := range []string{"/etc/systemd/system", "/usr/lib/systemd/system"} {
		paths, _ := filepath.Glob(filepath.Join(dir, "*.service"))
		for _, p := range paths {
			b, e := os.ReadFile(p)
			if e == nil && strings.Contains(string(b), executable) {
				return fmt.Errorf("installed service %s has no service manifest; run komari-host migrate --service %s --legacy-disable preserve", filepath.Base(p), strings.TrimSuffix(filepath.Base(p), ".service"))
			}
		}
	}
	if strings.HasPrefix(executable, "/opt/komari/") || strings.HasPrefix(executable, "/usr/lib/komari/") || strings.HasPrefix(executable, "/usr/libexec/komari/") {
		return fmt.Errorf("installation at %s requires a trusted service manifest; run komari-host migrate", executable)
	}
	return nil
}
