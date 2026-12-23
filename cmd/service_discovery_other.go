//go:build !linux

package cmd

func diagnoseMissingManifest(string) error { return nil }

func discoverRegisteredServiceManifest(bool) (*serviceConfig, error) { return nil, nil }

func setServiceDiscoveryPathsForTest(string, string) func() { return func() {} }
