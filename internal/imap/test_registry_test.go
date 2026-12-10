package imapserver

import "github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"

// testRegistry returns a fixed subscription or lookup error in IMAP tests.
type testRegistry struct {
	subscription *registry.Subscription
	err          error
}

// Match returns the fixture's configured subscription result.
func (registry testRegistry) Match(string) (*registry.Subscription, error) {
	return registry.subscription, registry.err
}
