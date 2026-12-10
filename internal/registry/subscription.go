package registry

import (
	"errors"
	"fmt"
	"regexp"
)

// Subscription routes matching email addresses to the three subscriber APIs.
type Subscription struct {
	ID         string `json:"id"`
	Pattern    string `json:"pattern"`
	InboundURL string `json:"inbound_url"`
	AuthURL    string `json:"auth_url"`
	MailboxURL string `json:"mailbox_url"`
	regex      *regexp.Regexp
}

// compile validates the subscription fields and caches its compiled pattern.
func compile(subscription *Subscription) error {
	if subscription == nil {
		return errors.New("subscription is required")
	}
	if subscription.ID == "" {
		return errors.New("subscription ID is required")
	}
	if subscription.Pattern == "" {
		return errors.New("subscription pattern is required")
	}

	compiled, err := regexp.Compile(subscription.Pattern)
	if err != nil {
		return fmt.Errorf("compile subscription pattern: %w", err)
	}
	subscription.regex = compiled
	return nil
}
