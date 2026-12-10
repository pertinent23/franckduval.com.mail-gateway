package smtpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
)

// Session tracks one SMTP transaction and forwards accepted messages to subscribers.
type Session struct {
	registry   SubscriptionLookup
	client     DeliveryClient
	sender     string
	recipients []recipient
	messageID  string
}

// Mail starts a new transaction and assigns its stable delivery identifier.
func (session *Session) Mail(from string, _ *smtp.MailOptions) error {
	session.sender = from
	session.recipients = nil
	messageID, err := newMessageID()
	if err != nil {
		return fmt.Errorf("create delivery ID: %w", err)
	}
	session.messageID = messageID
	return nil
}

// Rcpt accepts a recipient only when a configured subscription matches it.
func (session *Session) Rcpt(to string, _ *smtp.RcptOptions) error {
	subscription, err := session.registry.Match(to)
	if err != nil {
		return &smtp.SMTPError{Code: 550, Message: "recipient not handled by this server"}
	}
	if subscription.InboundURL == "" {
		return &smtp.SMTPError{Code: 451, Message: "recipient service is not configured"}
	}
	session.recipients = append(session.recipients, recipient{
		address:      to,
		subscription: subscription,
	})
	return nil
}

// Data reads one bounded message and returns the subscriber's SMTP accept/reject decision.
func (session *Session) Data(reader io.Reader) error {
	if len(session.recipients) == 0 {
		return &smtp.SMTPError{Code: 554, Message: "no valid recipients"}
	}

	const maxMessageSize = 25 << 20
	message, err := io.ReadAll(io.LimitReader(reader, maxMessageSize+1))
	if err != nil {
		return &smtp.SMTPError{Code: 451, Message: "failed to read message"}
	}
	if len(message) > maxMessageSize {
		return &smtp.SMTPError{Code: 552, Message: "message exceeds size limit"}
	}

	for _, recipient := range session.recipients {
		response, err := session.client.Deliver(context.Background(), recipient.subscription.InboundURL, backend.DeliveryRequest{
			Protocol:  "smtp",
			MessageID: session.messageID,
			Sender:    session.sender,
			Recipient: recipient.address,
			Raw:       message,
		})
		if err != nil {
			var serviceError *backend.ServiceError
			if errors.As(err, &serviceError) && serviceError.StatusCode >= 400 && serviceError.StatusCode < 500 &&
				serviceError.StatusCode != 408 && serviceError.StatusCode != 429 {
				return &smtp.SMTPError{Code: 550, Message: "recipient service rejected the message"}
			}
			return &smtp.SMTPError{Code: 451, Message: "recipient service is temporarily unavailable"}
		}
		if !response.Accepted {
			message := response.Message
			if message == "" {
				message = "recipient service rejected the message"
			}
			return &smtp.SMTPError{Code: 550, Message: message}
		}
	}
	return nil
}

// Reset clears the transaction state before the client starts another message.
func (session *Session) Reset() {
	session.sender = ""
	session.recipients = nil
	session.messageID = ""
}

// Logout releases the current transaction state when the SMTP connection ends.
func (session *Session) Logout() error {
	session.Reset()
	return nil
}

// newMessageID returns a random identifier shared by all recipients of a transaction.
func newMessageID() (string, error) {
	var value [16]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}
