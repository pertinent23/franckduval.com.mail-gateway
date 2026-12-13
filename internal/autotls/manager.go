package autotls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/registration"
)

const (
	defaultCADirURL = lego.LEDirectoryProduction
	renewBefore     = 30 * 24 * time.Hour
)

// Manager issues, caches, selects, and renews Let's Encrypt DNS-01 certificates.
type Manager struct {
	apiFile string
	certDir string
	token   string
	caURL   string
	user    *acmeUser

	provisionMu sync.Mutex
	certsMu     sync.RWMutex
	certs       map[string]tls.Certificate
}

// NewManager loads the Cloudflare token and creates or loads the persistent ACME account.
func NewManager(apiFile, certDir, email, caURL string) (*Manager, error) {
	token, err := readAPIToken(apiFile)
	if err != nil {
		return nil, err
	}
	if certDir == "" {
		return nil, errors.New("TLS certificate directory is required")
	}
	if caURL == "" {
		caURL = defaultCADirURL
	}
	if err := os.MkdirAll(certDir, 0o700); err != nil {
		return nil, fmt.Errorf("create TLS certificate directory: %w", err)
	}
	if err := os.Chmod(certDir, 0o700); err != nil {
		return nil, fmt.Errorf("secure TLS certificate directory: %w", err)
	}

	manager := &Manager{
		apiFile: apiFile,
		certDir: certDir,
		token:   token,
		caURL:   caURL,
		certs:   make(map[string]tls.Certificate),
	}
	if err := manager.loadAccount(email); err != nil {
		return nil, err
	}
	return manager, nil
}

// readAPIToken reads and trims a non-empty Cloudflare API token from disk.
func readAPIToken(apiFile string) (string, error) {
	tokenBytes, err := os.ReadFile(apiFile)
	if err != nil {
		return "", fmt.Errorf("read DNS API token file: %w", err)
	}
	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return "", errors.New("DNS API token file is empty")
	}
	return token, nil
}

// currentToken refreshes the Cloudflare token from disk if available, falling back to the cached value.
func (manager *Manager) currentToken() string {
	if manager.apiFile != "" {
		if refreshed, err := readAPIToken(manager.apiFile); err == nil {
			manager.token = refreshed
			return refreshed
		}
	}
	return manager.token
}

// loadAccount loads the persisted ACME account if it matches the configured CA directory,
// or generates a fresh account when absent or when switching between staging and production CAs.
func (manager *Manager) loadAccount(email string) error {
	path := filepath.Join(manager.certDir, "acme-account.json")
	data, err := os.ReadFile(path)
	if err == nil {
		var saved accountState
		if err := json.Unmarshal(data, &saved); err != nil {
			return fmt.Errorf("decode ACME account: %w", err)
		}
		if saved.CADirURL == "" || saved.CADirURL == manager.caURL {
			if len(saved.PrivateKey) == 0 {
				return errors.New("ACME account has no private key")
			}
			privateKey, err := certcrypto.ParsePEMPrivateKey(saved.PrivateKey)
			if err != nil {
				return fmt.Errorf("load ACME account private key: %w", err)
			}
			accountEmail := saved.Email
			if accountEmail == "" && email != "" {
				accountEmail = email
			}
			manager.user = &acmeUser{
				email:        accountEmail,
				privateKey:   privateKey,
				registration: saved.Registration,
			}
			return nil
		}
		if email == "" {
			email = saved.Email
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read ACME account: %w", err)
	}

	privateKey, err := certcrypto.GeneratePrivateKey(certcrypto.EC256)
	if err != nil {
		return fmt.Errorf("generate ACME account key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return fmt.Errorf("encode ACME account key: %w", err)
	}
	manager.user = &acmeUser{
		email:      email,
		privateKey: privateKey,
	}
	return manager.saveAccount(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// saveAccount atomically writes the ACME account key and registration metadata.
func (manager *Manager) saveAccount(privateKeyPEM []byte) error {
	data, err := json.Marshal(accountState{
		CADirURL:     manager.caURL,
		Email:        manager.user.email,
		PrivateKey:   privateKeyPEM,
		Registration: manager.user.registration,
	})
	if err != nil {
		return fmt.Errorf("encode ACME account: %w", err)
	}
	if err := writePrivateFile(manager.certDir, "acme-account.json", data); err != nil {
		return fmt.Errorf("persist ACME account: %w", err)
	}
	return nil
}

// saveAccountKey re-encodes the in-memory ACME private key and persists the account state.
func (manager *Manager) saveAccountKey() error {
	der, err := x509.MarshalPKCS8PrivateKey(manager.user.privateKey)
	if err != nil {
		return fmt.Errorf("encode ACME account key: %w", err)
	}
	return manager.saveAccount(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// client initializes a Cloudflare DNS-01 ACME client and registers the account if needed.
func (manager *Manager) client() (*lego.Client, error) {
	config := lego.NewConfig(manager.user)
	config.CADirURL = manager.caURL
	config.Certificate.KeyType = certcrypto.EC256
	config.HTTPClient = &http.Client{Timeout: 2 * time.Minute}

	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("create ACME client: %w", err)
	}
	providerConfig := cloudflare.NewDefaultConfig()
	providerConfig.AuthToken = manager.currentToken()
	provider, err := cloudflare.NewDNSProviderConfig(providerConfig)
	if err != nil {
		return nil, fmt.Errorf("configure Cloudflare DNS provider: %w", err)
	}
	if err := client.Challenge.SetDNS01Provider(provider); err != nil {
		return nil, fmt.Errorf("configure ACME DNS challenge: %w", err)
	}

	if manager.user.registration == nil {
		registered, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("register ACME account: %w", err)
		}
		manager.user.registration = registered
		if err := manager.saveAccountKey(); err != nil {
			return nil, err
		}
	}
	return client, nil
}

// EnsureCertificate provisions a certificate covering both the domain and its first-level
// mail subdomains (*.domain) if absent, and renews it before expiry.
func (manager *Manager) EnsureCertificate(domain string) error {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if domain == "" || strings.ContainsAny(domain, `/\`) || strings.Contains(domain, "..") || strings.HasPrefix(domain, ".") {
		return errors.New("invalid TLS certificate domain")
	}

	manager.provisionMu.Lock()
	defer manager.provisionMu.Unlock()

	state, pair, exists, err := manager.loadCertificate(domain)
	if err != nil {
		return err
	}
	if exists && pair.Leaf.NotAfter.After(time.Now().Add(renewBefore)) {
		manager.cacheCertificate(domain, pair)
		return nil
	}

	client, err := manager.client()
	if err != nil {
		return manager.keepValidCertificate(domain, pair, exists, err)
	}

	var issued *certificate.Resource
	if exists && state.CertURL != "" && pair.Leaf.VerifyHostname("mail."+domain) == nil {
		issued, err = client.Certificate.RenewWithOptions(certificate.Resource{
			Domain:        state.Domain,
			CertURL:       state.CertURL,
			CertStableURL: state.CertStableURL,
			PrivateKey:    state.PrivateKey,
			Certificate:   state.Certificate,
		}, &certificate.RenewOptions{Bundle: true})
	} else {
		issued, err = obtainDomainCertificate(client, domain)
	}
	if err != nil {
		return manager.keepValidCertificate(domain, pair, exists, fmt.Errorf("obtain certificate for %s: %w", domain, err))
	}

	state = certificateState{
		CADirURL:      manager.caURL,
		Domain:        domain,
		CertURL:       issued.CertURL,
		CertStableURL: issued.CertStableURL,
		PrivateKey:    issued.PrivateKey,
		Certificate:   issued.Certificate,
	}
	encoded, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode certificate for %s: %w", domain, err)
	}
	if err := writePrivateFile(manager.certDir, domain+".json", encoded); err != nil {
		return fmt.Errorf("persist certificate for %s: %w", domain, err)
	}

	pair, err = tls.X509KeyPair(state.Certificate, state.PrivateKey)
	if err != nil {
		return fmt.Errorf("load issued certificate for %s: %w", domain, err)
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return fmt.Errorf("parse issued certificate for %s: %w", domain, err)
		}
	}
	manager.cacheCertificate(domain, pair)
	return nil
}

// obtainDomainCertificate requests a SAN certificate for domain and *.domain so mail
// hostnames such as mail.<domain>, imap.<domain>, smtp.<domain>, and pop3.<domain> work,
// falling back to the bare domain if the ACME CA forbids wildcards.
func obtainDomainCertificate(client *lego.Client, domain string) (*certificate.Resource, error) {
	issued, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{domain, "*." + domain},
		Bundle:  true,
	})
	if err == nil {
		return issued, nil
	}
	fallback, fallbackErr := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{domain},
		Bundle:  true,
	})
	if fallbackErr == nil {
		return fallback, nil
	}
	return nil, err
}

// loadCertificate reads and parses a persisted domain certificate when issued by the current CA.
func (manager *Manager) loadCertificate(domain string) (certificateState, tls.Certificate, bool, error) {
	path := filepath.Join(manager.certDir, domain+".json")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return certificateState{}, tls.Certificate{}, false, nil
	}
	if err != nil {
		return certificateState{}, tls.Certificate{}, false, fmt.Errorf("read certificate for %s: %w", domain, err)
	}
	var state certificateState
	if err := json.Unmarshal(data, &state); err != nil {
		return certificateState{}, tls.Certificate{}, false, fmt.Errorf("decode certificate for %s: %w", domain, err)
	}
	if state.CADirURL != "" && state.CADirURL != manager.caURL {
		return certificateState{}, tls.Certificate{}, false, nil
	}
	pair, err := tls.X509KeyPair(state.Certificate, state.PrivateKey)
	if err != nil {
		return certificateState{}, tls.Certificate{}, false, fmt.Errorf("load certificate for %s: %w", domain, err)
	}
	if pair.Leaf == nil {
		pair.Leaf, err = x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return certificateState{}, tls.Certificate{}, false, fmt.Errorf("parse certificate for %s: %w", domain, err)
		}
	}
	return state, pair, true, nil
}

// keepValidCertificate keeps serving an unexpired certificate if renewal transiently fails.
func (manager *Manager) keepValidCertificate(domain string, pair tls.Certificate, exists bool, cause error) error {
	if exists && pair.Leaf.NotAfter.After(time.Now()) {
		manager.cacheCertificate(domain, pair)
		log.Printf("TLS certificate renewal for %s failed; continuing with the current certificate: %v", domain, cause)
		return nil
	}
	return cause
}

// cacheCertificate stores a parsed TLS certificate in the SNI lookup table.
func (manager *Manager) cacheCertificate(domain string, pair tls.Certificate) {
	manager.certsMu.Lock()
	manager.certs[domain] = pair
	manager.certsMu.Unlock()
}

// RetainDomains evicts cached certificates for domains that no longer have active subscriptions.
func (manager *Manager) RetainDomains(activeDomains []string) {
	keep := make(map[string]struct{}, len(activeDomains))
	for _, domain := range activeDomains {
		normalized := strings.ToLower(strings.TrimSuffix(domain, "."))
		if normalized != "" {
			keep[normalized] = struct{}{}
		}
	}

	manager.certsMu.Lock()
	for cachedDomain := range manager.certs {
		if _, ok := keep[cachedDomain]; !ok {
			delete(manager.certs, cachedDomain)
		}
	}
	manager.certsMu.Unlock()
}

// GetCertificate selects the certificate matching the TLS SNI host, supporting
// both exact email domains (example.com) and mail subdomains (mail.example.com).
func (manager *Manager) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	serverName := strings.ToLower(strings.TrimSuffix(hello.ServerName, "."))
	manager.certsMu.RLock()
	defer manager.certsMu.RUnlock()

	if certificate, exists := manager.certs[serverName]; exists {
		return &certificate, nil
	}
	if _, parent, ok := strings.Cut(serverName, "."); ok && parent != "" {
		if certificate, exists := manager.certs[parent]; exists &&
			certificate.Leaf != nil && certificate.Leaf.VerifyHostname(serverName) == nil {
			return &certificate, nil
		}
	}
	for _, certificate := range manager.certs {
		if serverName != "" && certificate.Leaf != nil && certificate.Leaf.VerifyHostname(serverName) == nil {
			matched := certificate
			return &matched, nil
		}
	}
	if serverName == "" && len(manager.certs) > 0 {
		domains := make([]string, 0, len(manager.certs))
		for cachedDomain := range manager.certs {
			domains = append(domains, cachedDomain)
		}
		sort.Strings(domains)
		certificate := manager.certs[domains[0]]
		return &certificate, nil
	}
	return nil, fmt.Errorf("no TLS certificate is available for %q", hello.ServerName)
}

// RunRenewal periodically renews cached certificates before they expire.
func (manager *Manager) RunRenewal(ctx context.Context) {
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			manager.certsMu.RLock()
			domains := make([]string, 0, len(manager.certs))
			for domain := range manager.certs {
				domains = append(domains, domain)
			}
			manager.certsMu.RUnlock()
			for _, domain := range domains {
				if ctx.Err() != nil {
					return
				}
				if err := manager.EnsureCertificate(domain); err != nil {
					log.Printf("TLS certificate renewal for %s failed: %v", domain, err)
				}
			}
		}
	}
}

// writePrivateFile atomically writes sensitive data with 0600 permissions.
func writePrivateFile(directory, name string, data []byte) error {
	file, err := os.CreateTemp(directory, ".tls-*.tmp")
	if err != nil {
		return err
	}
	tempPath := file.Name()
	defer os.Remove(tempPath)

	if err := file.Chmod(0o600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, filepath.Join(directory, name))
}
