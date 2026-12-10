package smtpserver

import (
	"github.com/emersion/go-smtp"
)

// Backend adapts the subscription registry and subscriber client to go-smtp.
type Backend struct {
	Registry SubscriptionLookup
	Client   DeliveryClient
}

// NewSession creates the per-connection SMTP state used by go-smtp.
func (backend *Backend) NewSession(*smtp.Conn) (smtp.Session, error) {
	return &Session{
		registry: backend.Registry,
		client:   backend.Client,
	}, nil
}
