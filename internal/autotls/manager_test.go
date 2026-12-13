package autotls

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-acme/lego/v4/registration"
)

// TestNewManagerPersistsPrivateACMEAccount checks private ACME state persistence and CA rotation.
func TestNewManagerPersistsPrivateACMEAccount(t *testing.T) {
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "cloudflare-token")
	if err := os.WriteFile(tokenPath, []byte("test-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	certDirectory := filepath.Join(directory, "certs")

	manager, err := NewManager(tokenPath, certDirectory, "ops@example.com", "https://acme-staging.example/directory")
	if err != nil {
		t.Fatal(err)
	}
	if manager.token != "test-token" {
		t.Fatalf("loaded API token = %q, want trimmed token", manager.token)
	}
	manager.user.registration = &registration.Resource{URI: "https://acme-staging.example/acct/1"}
	if err := manager.saveAccountKey(); err != nil {
		t.Fatal(err)
	}

	accountPath := filepath.Join(certDirectory, "acme-account.json")
	accountInfo, err := os.Stat(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := accountInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("ACME account file permissions = %04o, want 0600", got)
	}
	directoryInfo, err := os.Stat(certDirectory)
	if err != nil {
		t.Fatal(err)
	}
	if got := directoryInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("certificate directory permissions = %04o, want 0700", got)
	}

	reloaded, err := NewManager(tokenPath, certDirectory, "", "https://acme-staging.example/directory")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.user.email != "ops@example.com" || reloaded.user.registration == nil {
		t.Fatalf("reloaded ACME account = %#v, want persisted staging account", reloaded.user)
	}

	switchedCA, err := NewManager(tokenPath, certDirectory, "", "https://acme-prod.example/directory")
	if err != nil {
		t.Fatal(err)
	}
	if switchedCA.user.email != "ops@example.com" || switchedCA.user.registration != nil {
		t.Fatalf("switched CA account = %#v, want preserved email and reset registration", switchedCA.user)
	}
}

// TestGetCertificateSelectsByServerNameAndWildcardSubdomain checks exact, mail-subdomain, and empty SNI lookups.
func TestGetCertificateSelectsByServerNameAndWildcardSubdomain(t *testing.T) {
	manager := &Manager{
		certs: map[string]tls.Certificate{
			"example.com": {
				Leaf: &x509.Certificate{DNSNames: []string{"example.com", "*.example.com"}},
			},
			"unused.example": {
				Leaf: &x509.Certificate{DNSNames: []string{"unused.example"}},
			},
		},
	}

	certificate, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: "EXAMPLE.COM."})
	if err != nil || certificate.Leaf.DNSNames[0] != "example.com" {
		t.Fatalf("exact SNI certificate = (%#v, %v)", certificate, err)
	}

	mailCert, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: "mail.example.com"})
	if err != nil || mailCert.Leaf.DNSNames[0] != "example.com" {
		t.Fatalf("wildcard mail subdomain certificate = (%#v, %v)", mailCert, err)
	}

	if _, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: "deep.mail.example.com"}); err == nil {
		t.Fatal("GetCertificate() matched a multi-level subdomain against a single-level wildcard")
	}

	noSNI, err := manager.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || noSNI.Leaf.DNSNames[0] != "example.com" {
		t.Fatalf("no-SNI certificate = (%#v, %v)", noSNI, err)
	}

	manager.RetainDomains([]string{"example.com"})
	if _, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: "unused.example"}); err == nil {
		t.Fatal("RetainDomains() did not evict removed domain")
	}
}
