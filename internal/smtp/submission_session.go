package smtpserver

import (
	"context"
	"errors"
	"io"
	"log"
	"strings"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// SubmissionSession tracks authentication and one outgoing SMTP transaction.
type SubmissionSession struct {
	ctx          context.Context
	cancel       context.CancelFunc
	registry     SubscriptionLookup
	client       SubmissionClient
	subscription *registry.Subscription
	email        string
	sender       string
	recipients   []string
}

// AuthMechanisms advertises PLAIN and LOGIN, which are only available after TLS by default.
func (session *SubmissionSession) AuthMechanisms() []string {
	return []string{sasl.Plain, sasl.Login}
}

// Auth creates a SASL authenticator backed by the subscription auth callback.
func (session *SubmissionSession) Auth(mechanism string) (sasl.Server, error) {
	switch strings.ToUpper(mechanism) {
	case sasl.Plain:
		return &plainSASLServer{
			inner: sasl.NewPlainServer(func(authzid, username, password string) error {
				return session.authenticate(username, password, authzid)
			}),
		}, nil
	case sasl.Login:
		return &loginSASLServer{
			authenticate: func(username, password string) error {
				return session.authenticate(username, password, "")
			},
		}, nil
	default:
		return nil, smtp.ErrAuthUnknownMechanism
	}
}

// authenticate verifies credentials and outbound routing against the matched subscriber.
func (session *SubmissionSession) authenticate(username, password, authzid string) error {
	username = strings.TrimSpace(username)
	authzid = strings.TrimSpace(authzid)
	if username == "" || (authzid != "" && !sameEmailAddress(authzid, username)) {
		return smtp.ErrAuthFailed
	}
	subscription, err := session.registry.Match(username)
	if err != nil || subscription == nil {
		return smtp.ErrAuthFailed
	}
	if subscription.AuthURL == "" {
		log.Printf("SMTP submission auth rejected: subscription %q has no auth_url configured", subscription.ID)
		return smtp.ErrAuthFailed
	}
	if subscription.OutboundURL == "" {
		log.Printf("SMTP submission auth rejected: subscription %q has no outbound_url configured", subscription.ID)
		return smtp.ErrAuthFailed
	}
	if err := session.client.Authenticate(
		session.ctx,
		subscription.AuthURL,
		submissionProtocol,
		username,
		username,
		password,
	); err != nil {
		if errors.Is(err, backend.ErrUnauthorized) {
			return smtp.ErrAuthFailed
		}
		log.Print("SMTP authentication callback failed")
		return &smtp.SMTPError{
			Code:         454,
			EnhancedCode: smtp.EnhancedCode{4, 7, 0},
			Message:      "authentication service unavailable",
		}
	}
	session.subscription = subscription
	session.email = username
	return nil
}

// Mail requires authentication and restricts the envelope sender to the authenticated address.
func (session *SubmissionSession) Mail(from string, _ *smtp.MailOptions) error {
	session.sender = ""
	session.recipients = nil
	if session.subscription == nil {
		return smtp.ErrAuthRequired
	}
	from = strings.TrimSpace(from)
	if from == "" || !sameEmailAddress(from, session.email) {
		return &smtp.SMTPError{
			Code:         553,
			EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message:      "sender does not match authenticated account",
		}
	}
	session.sender = from
	return nil
}

// Rcpt accepts valid recipients only after successful authentication.
func (session *SubmissionSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	if session.subscription == nil {
		return smtp.ErrAuthRequired
	}
	to = strings.TrimSpace(to)
	if !isValidEnvelopeRecipient(to) {
		return &smtp.SMTPError{
			Code:         553,
			EnhancedCode: smtp.EnhancedCode{5, 1, 3},
			Message:      "invalid recipient address",
		}
	}
	for _, recipient := range session.recipients {
		if sameEmailAddress(recipient, to) {
			return nil
		}
	}
	session.recipients = append(session.recipients, to)
	return nil
}

// Data posts the complete authenticated message to the subscription's outbound callback.
func (session *SubmissionSession) Data(reader io.Reader) error {
	if session.subscription == nil {
		return smtp.ErrAuthRequired
	}
	if session.sender == "" || len(session.recipients) == 0 {
		return &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 5, 1},
			Message:      "no valid SMTP transaction",
		}
	}

	message, err := io.ReadAll(io.LimitReader(reader, maxMessageSize+1))
	if err != nil {
		var smtpErr *smtp.SMTPError
		if errors.Is(err, smtp.ErrDataTooLarge) || (errors.As(err, &smtpErr) && smtpErr.Code == 552) {
			return &smtp.SMTPError{
				Code:         552,
				EnhancedCode: smtp.EnhancedCode{5, 3, 4},
				Message:      "message exceeds size limit",
			}
		}
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 0},
			Message:      "failed to read message",
		}
	}
	if len(message) > maxMessageSize {
		return &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      "message exceeds size limit",
		}
	}

	ctx, cancel := context.WithTimeout(session.ctx, deliveryTimeout)
	defer cancel()
	response, err := session.client.Submit(ctx, session.subscription.OutboundURL, backend.SubmissionRequest{
		Protocol:   submissionProtocol,
		Email:      session.email,
		MessageID:  computeSubmissionID(session.sender, session.recipients, message),
		Sender:     session.sender,
		Recipients: append([]string(nil), session.recipients...),
		Raw:        message,
	})
	if err != nil {
		if errors.Is(err, backend.ErrUnauthorized) {
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "outbound service rejected the message",
			}
		}
		var serviceError *backend.ServiceError
		if errors.As(err, &serviceError) && serviceError.StatusCode >= 400 && serviceError.StatusCode < 500 &&
			serviceError.StatusCode != 408 && serviceError.StatusCode != 429 {
			return &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "outbound service rejected the message",
			}
		}
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 2},
			Message:      "outbound service is temporarily unavailable",
		}
	}
	if !response.Accepted {
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message:      sanitizeSMTPMessage(response.Message, "outbound service rejected the message"),
		}
	}
	return nil
}

// Reset clears transaction state but preserves the authenticated identity.
func (session *SubmissionSession) Reset() {
	session.sender = ""
	session.recipients = nil
}

// Logout releases session resources.
func (session *SubmissionSession) Logout() error {
	session.Reset()
	session.cancel()
	return nil
}
