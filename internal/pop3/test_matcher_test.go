package pop3

import "github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"

// testMatcher matches one fixed email address and records the last lookup.
type testMatcher struct {
	subscription *registry.Subscription
	email        string
}

// Match returns the fixture subscription only for its configured test address.
func (matcher *testMatcher) Match(email string) (*registry.Subscription, error) {
	matcher.email = email
	if email != "user@example.test" {
		return nil, registry.ErrSubscriptionNotFound
	}
	return matcher.subscription, nil
}
