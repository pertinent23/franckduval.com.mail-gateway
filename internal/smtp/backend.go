package smtpserver

import (
	"log"

	"github.com/emersion/go-smtp"
)

// Backend adapts the subscription registry and subscriber client to go-smtp.
type Backend struct {
	Registry SubscriptionLookup
	Client   DeliveryClient
}

// NewSession creates and logs the per-connection SMTP state used by go-smtp.
func (backend *Backend) NewSession(conn *smtp.Conn) (smtp.Session, error) {
	id := nextInboundSessionID()
	remoteAddr, localAddr, helo, tlsActive := inspectSMTPConn(conn)
	session := &Session{
		id:         id,
		remoteAddr: remoteAddr,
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
