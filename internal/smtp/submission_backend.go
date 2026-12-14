package smtpserver

import (
	"context"
	"log"

	"github.com/emersion/go-smtp"
)

// SubmissionBackend authenticates SMTP clients and routes submitted messages.
type SubmissionBackend struct {
	Registry SubscriptionLookup
	Client   SubmissionClient
}

// NewSession creates and logs the per-connection authenticated submission state.
func (backend *SubmissionBackend) NewSession(conn *smtp.Conn) (smtp.Session, error) {
	id := nextSubmissionSessionID()
	remoteAddr, localAddr, helo, tlsActive := inspectSMTPConn(conn)
	ctx, cancel := context.WithCancel(context.Background())
	session := &SubmissionSession{
		id:         id,
		remoteAddr: remoteAddr,
		ctx:        ctx,
		cancel:     cancel,
		registry:   backend.Registry,
		client:     backend.Client,
	}
	log.Printf(
		"%s session opened (local=%q helo=%q tls=%t)",
		session.prefix(),
		localAddr,
		helo,
		tlsActive,
	)
	return session, nil
}
