package api

// testTLSProvisioner records provisioned and retained TLS domains in API tests.
type testTLSProvisioner struct {
	domain   string
	calls    int
	retained []string
	err      error
}

// EnsureCertificate records the requested domain and returns any configured failure.
func (provisioner *testTLSProvisioner) EnsureCertificate(domain string) error {
	provisioner.domain = domain
	provisioner.calls++
	return provisioner.err
}

// RetainDomains records the remaining active domains after a subscription removal.
func (provisioner *testTLSProvisioner) RetainDomains(activeDomains []string) {
	provisioner.retained = make([]string, len(activeDomains))
	copy(provisioner.retained, activeDomains)
}
