package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
)

// loadTLSConfig returns nil when neither TLS file is configured or both are absent.
func loadTLSConfig(certPath, keyPath string) (*tls.Config, error) {
	if certPath == "" && keyPath == "" {
		return nil, nil
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE must both be configured")
	}

	certErr := checkFile(certPath)
	keyErr := checkFile(keyPath)
	if errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist) {
		return nil, nil
	}
	if certErr != nil {
		return nil, fmt.Errorf("check TLS certificate file: %w", certErr)
	}
	if keyErr != nil {
		return nil, fmt.Errorf("check TLS key file: %w", keyErr)
	}

	certificate, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// checkFile reports whether a path exists and is accessible.
func checkFile(path string) error {
	_, err := os.Stat(path)
	return err
}
