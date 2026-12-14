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
	id           uint64
	remoteAddr   string
	ctx          context.Context
	cancel       context.CancelFunc
	registry     SubscriptionLookup
	client       SubmissionClient
	subscription *registry.Subscription
	email        string
	sender       string
	recipients   []string
}

// prefix returns the structured log prefix for this authenticated submission session.
func (session *SubmissionSession) prefix() string {
	return formatSMTPPrefix("SMTP-SUB", session.id, session.remoteAddr)
}

// AuthMechanisms advertises PLAIN and LOGIN, which are only available after TLS by default.
func (session *SubmissionSession) AuthMechanisms() []string {
	return []string{sasl.Plain, sasl.Login}
}

// Auth creates a SASL authenticator backed by the subscription auth callback.
func (session *SubmissionSession) Auth(mechanism string) (sasl.Server, error) {
	upperMechanism := strings.ToUpper(mechanism)
	switch upperMechanism {
	case sasl.Plain:
		return &plainSASLServer{
			inner: sasl.NewPlainServer(func(authzid, username, password string) error {
				return session.authenticateAndLog(upperMechanism, username, password, authzid)
			}),
		}, nil
	case sasl.Login:
		return &loginSASLServer{
			authenticate: func(username, password string) error {
				return session.authenticateAndLog(upperMechanism, username, password, "")
			},
		}, nil
	default:
		log.Printf("%s C: AUTH %s -> S: %s", session.prefix(), upperMechanism, describeSMTPStatus(454, smtp.ErrAuthUnknownMechanism))
		return nil, smtp.ErrAuthUnknownMechanism
	}
}

// authenticateAndLog runs credential verification and logs the sanitized command and SMTP outcome.
func (session *SubmissionSession) authenticateAndLog(mechanism, username, password, authzid string) error {
	trimmedUser := strings.TrimSpace(username)
	reason, err := session.authenticate(username, password, authzid)
	if err != nil {
		log.Printf(
			"%s C: AUTH %s user=%q [REDACTED] -> S: %s (reason=%s)",
			session.prefix(),
			mechanism,
			trimmedUser,
			describeSMTPStatus(454, err),
			reason,
		)
		return err
	}
	log.Printf(
		"%s C: AUTH %s user=%q [REDACTED] -> S: 235 2.0.0 Authentication succeeded (sub=%q)",
		session.prefix(),
		mechanism,
		session.email,
		session.subscription.ID,
	)
	return nil
}

// authenticate verifies credentials and outbound routing against the matched subscriber.
func (session *SubmissionSession) authenticate(username, password, authzid string) (string, error) {
	username = strings.TrimSpace(username)
	authzid = strings.TrimSpace(authzid)
	if username == "" {
		return "empty username", smtp.ErrAuthFailed
	}
	if authzid != "" && !sameEmailAddress(authzid, username) {
		return "authzid mismatch", smtp.ErrAuthFailed
	}
	subscription, err := session.registry.Match(username)
	if err != nil || subscription == nil {
		return "no matching subscription", smtp.ErrAuthFailed
	}
	if subscription.AuthURL == "" {
		return "subscription missing auth_url", smtp.ErrAuthFailed
	}
	if subscription.OutboundURL == "" {
		return "subscription missing outbound_url", smtp.ErrAuthFailed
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
			return "rejected by subscriber auth_url", smtp.ErrAuthFailed
		}
		return "auth_url callback error", &smtp.SMTPError{
			Code:         454,
			EnhancedCode: smtp.EnhancedCode{4, 7, 0},
			Message:      "authentication service unavailable",
		}
	}
	session.subscription = subscription
	session.email = username
	return "", nil
}

// Mail requires authentication and restricts the envelope sender to the authenticated address.
func (session *SubmissionSession) Mail(from string, _ *smtp.MailOptions) error {
	trimmed := strings.TrimSpace(from)
	err := session.mail(trimmed)
	log.Printf("%s C: MAIL FROM:<%s> -> S: %s", session.prefix(), trimmed, describeSMTPStatus(451, err))
	return err
}

// mail validates and records the authenticated sender envelope.
func (session *SubmissionSession) mail(from string) error {
	session.sender = ""
	session.recipients = nil
	if session.subscription == nil {
		return smtp.ErrAuthRequired
	}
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
	trimmed := strings.TrimSpace(to)
	err := session.rcpt(trimmed)
	log.Printf("%s C: RCPT TO:<%s> -> S: %s", session.prefix(), trimmed, describeSMTPStatus(451, err))
	return err
}

// rcpt validates and appends an outgoing recipient address.
func (session *SubmissionSession) rcpt(to string) error {
	if session.subscription == nil {
		return smtp.ErrAuthRequired
	}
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
	size, messageID, err := session.submitData(reader)
	if err != nil {
		log.Printf(
			"%s C: DATA (%d bytes, from=%q, rcpts=%v) -> S: %s",
			session.prefix(),
			size,
			session.sender,
			session.recipients,
			describeSMTPStatus(554, err),
		)
		return err
	}
	log.Printf(
		"%s C: DATA (%d bytes, from=%q, rcpts=%v) -> S: 250 2.0.0 OK: queued (msg_id=%q)",
		session.prefix(),
		size,
		session.sender,
		session.recipients,
		messageID,
	)
	return nil
}

// submitData reads, bounds, and forwards the outgoing message to the subscriber outbound_url.
func (session *SubmissionSession) submitData(reader io.Reader) (int, string, error) {
	if session.subscription == nil {
		return 0, "", smtp.ErrAuthRequired
	}
	if session.sender == "" || len(session.recipients) == 0 {
		return 0, "", &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 5, 1},
			Message:      "no valid SMTP transaction",
		}
	}

	message, err := io.ReadAll(io.LimitReader(reader, maxMessageSize+1))
	if err != nil {
		var smtpErr *smtp.SMTPError
		if errors.Is(err, smtp.ErrDataTooLarge) || (errors.As(err, &smtpErr) && smtpErr.Code == 552) {
			return len(message), "", &smtp.SMTPError{
				Code:         552,
				EnhancedCode: smtp.EnhancedCode{5, 3, 4},
				Message:      "message exceeds size limit",
			}
		}
		return len(message), "", &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 0},
			Message:      "failed to read message",
		}
	}
	if len(message) > maxMessageSize {
		return len(message), "", &smtp.SMTPError{
			Code:         552,
			EnhancedCode: smtp.EnhancedCode{5, 3, 4},
			Message:      "message exceeds size limit",
		}
	}

	messageID := computeSubmissionID(session.sender, session.recipients, message)
	ctx, cancel := context.WithTimeout(session.ctx, deliveryTimeout)
	defer cancel()
	response, err := session.client.Submit(ctx, session.subscription.OutboundURL, backend.SubmissionRequest{
		Protocol:   submissionProtocol,
		Email:      session.email,
		MessageID:  messageID,
		Sender:     session.sender,
		Recipients: append([]string(nil), session.recipients...),
		Raw:        message,
	})
	if err != nil {
		if errors.Is(err, backend.ErrUnauthorized) {
			return len(message), messageID, &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "outbound service rejected the message",
			}
		}
		var serviceError *backend.ServiceError
		if errors.As(err, &serviceError) && serviceError.StatusCode >= 400 && serviceError.StatusCode < 500 &&
			serviceError.StatusCode != 408 && serviceError.StatusCode != 429 {
			return len(message), messageID, &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      "outbound service rejected the message",
			}
		}
		return len(message), messageID, &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 4, 2},
			Message:      "outbound service is temporarily unavailable",
		}
	}
	if !response.Accepted {
		return len(message), messageID, &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 7, 1},
			Message:      sanitizeSMTPMessage(response.Message, "outbound service rejected the message"),
		}
	}
	return len(message), messageID, nil
}

// Reset clears transaction state but preserves the authenticated identity.
func (session *SubmissionSession) Reset() {
	session.sender = ""
	session.recipients = nil
}

// Logout releases session resources.
func (session *SubmissionSession) Logout() error {
	session.Reset()
	if session.cancel != nil {
		session.cancel()
	}
	if session.id > 0 {
		log.Printf("%s session closed (user=%q)", session.prefix(), session.email)
	}
	return nil
}
