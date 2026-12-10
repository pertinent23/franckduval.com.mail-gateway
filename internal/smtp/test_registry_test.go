package smtpserver

import "github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"

// testRegistry is a controllable subscription lookup for SMTP tests.
type testRegistry struct {
	subscription *registry.Subscription
	err          error
}

// Match returns the fixture subscription and configured lookup error.
func (registry testRegistry) Match(string) (*registry.Subscription, error) {
	return registry.subscription, registry.err
}
