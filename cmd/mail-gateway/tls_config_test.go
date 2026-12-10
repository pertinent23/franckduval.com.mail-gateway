package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadTLSConfigDisablesTLSWhenFilesAreNotConfigured checks TLS is optional.
func TestLoadTLSConfigDisablesTLSWhenFilesAreNotConfigured(t *testing.T) {
	config, err := loadTLSConfig("", "")
	if err != nil {
		t.Fatal(err)
	}
	if config != nil {
		t.Fatal("loadTLSConfig() returned a TLS config without configured files")
	}
}

// TestLoadTLSConfigDisablesTLSWhenBothFilesAreAbsent allows deployments without certificates.
func TestLoadTLSConfigDisablesTLSWhenBothFilesAreAbsent(t *testing.T) {
	directory := t.TempDir()
	config, err := loadTLSConfig(filepath.Join(directory, "tls.crt"), filepath.Join(directory, "tls.key"))
	if err != nil {
		t.Fatal(err)
	}
	if config != nil {
		t.Fatal("loadTLSConfig() returned a TLS config for absent files")
	}
}

// TestLoadTLSConfigRejectsPartialConfiguration avoids silently disabling misconfigured TLS.
func TestLoadTLSConfigRejectsPartialConfiguration(t *testing.T) {
	if _, err := loadTLSConfig("/not/configured.crt", ""); err == nil {
		t.Fatal("loadTLSConfig() accepted a partial file configuration")
	}

	directory := t.TempDir()
	certPath := filepath.Join(directory, "tls.crt")
	keyPath := filepath.Join(directory, "tls.key")
	if err := os.WriteFile(certPath, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTLSConfig(certPath, keyPath); err == nil {
		t.Fatal("loadTLSConfig() accepted a missing key file")
	}
}

// TestLoadTLSConfigRejectsInvalidFiles makes invalid supplied certificates an explicit error.
func TestLoadTLSConfigRejectsInvalidFiles(t *testing.T) {
	directory := t.TempDir()
	certPath := filepath.Join(directory, "tls.crt")
	keyPath := filepath.Join(directory, "tls.key")
	if err := os.WriteFile(certPath, []byte("certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTLSConfig(certPath, keyPath); err == nil {
		t.Fatal("loadTLSConfig() accepted invalid TLS files")
	}
}
