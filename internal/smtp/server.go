package smtpserver

import (
	"context"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// SubscriptionLookup resolves an SMTP recipient to its subscriber configuration.
type SubscriptionLookup interface {
	Match(email string) (*registry.Subscription, error)
}

// DeliveryClient posts inbound messages to a subscriber endpoint.
type DeliveryClient interface {
	Deliver(ctx context.Context, endpoint string, input backend.DeliveryRequest) (backend.DeliveryResponse, error)
}

// NewServer constructs the SMTP protocol server with message and connection limits.
func NewServer(subscriptions SubscriptionLookup, client DeliveryClient) *smtp.Server {
	server := smtp.NewServer(&Backend{
		Registry: subscriptions,
		Client:   client,
	})
	server.Domain = "mail-gateway"
	server.MaxRecipients = 100
	server.MaxMessageBytes = 25 << 20
	server.ReadTimeout = 5 * time.Minute
	server.WriteTimeout = 5 * time.Minute
	return server
}
