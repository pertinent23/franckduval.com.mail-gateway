package smtpserver

import (
	"context"

	"github.com/emersion/go-smtp"
)

// SubmissionBackend authenticates SMTP clients and routes submitted messages.
type SubmissionBackend struct {
	Registry SubscriptionLookup
	Client   SubmissionClient
}

// NewSession creates the per-connection authenticated submission state.
func (backend *SubmissionBackend) NewSession(*smtp.Conn) (smtp.Session, error) {
	ctx, cancel := context.WithCancel(context.Background())
	return &SubmissionSession{
		ctx:      ctx,
		cancel:   cancel,
		registry: backend.Registry,
		client:   backend.Client,
	}, nil
}
