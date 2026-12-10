package imapserver

import (
	"context"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// SubscriptionLookup resolves an IMAP login address to its subscriber.
type SubscriptionLookup interface {
	Match(email string) (*registry.Subscription, error)
}

// Service implements the subscriber authentication and mailbox callback contract.
type Service interface {
	Authenticate(ctx context.Context, endpoint, protocol, email, username, password string) error
	Execute(ctx context.Context, endpoint, protocol, email, operation string, input, output any) error
}
