package smtpserver

import (
	"context"
	"time"

	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

const (
	// maxMessageSize is the maximum RFC 5322 message payload accepted by the gateway (25 MiB).
	maxMessageSize = 25 << 20
	// deliveryTimeout bounds total subscriber webhook execution time for one SMTP DATA command.
	deliveryTimeout = 2 * time.Minute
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
	// Allow a small margin above maxMessageSize in go-smtp's wire reader so exact-limit
	// messages reach the end-of-data marker cleanly while Session.Data enforces 25 MiB with 552.
	server.MaxMessageBytes = maxMessageSize + 4096
	server.EnableSMTPUTF8 = true
	server.ReadTimeout = 5 * time.Minute
	server.WriteTimeout = 5 * time.Minute
	return server
}
