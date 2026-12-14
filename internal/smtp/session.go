package smtpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"strings"

	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
)

// Session tracks one SMTP transaction and forwards accepted messages to subscribers.
type Session struct {
	id         uint64
	remoteAddr string
	registry   SubscriptionLookup
	client     DeliveryClient
	sender     string
	recipients []recipient
}

// prefix returns the structured log prefix for this inbound SMTP session.
func (session *Session) prefix() string {
	return formatSMTPPrefix("SMTP", session.id, session.remoteAddr)
}

// Mail starts a new SMTP envelope transaction.
func (session *Session) Mail(from string, _ *smtp.MailOptions) error {
	session.sender = strings.TrimSpace(from)
	session.recipients = nil
	log.Printf("%s C: MAIL FROM:<%s> -> S: 250 2.0.0 OK", session.prefix(), session.sender)
	return nil
}

// Rcpt accepts a syntactically valid recipient only when a configured subscription matches it.
func (session *Session) Rcpt(to string, _ *smtp.RcptOptions) error {
	to = strings.TrimSpace(to)
	err := session.rcpt(to)
	log.Printf("%s C: RCPT TO:<%s> -> S: %s", session.prefix(), to, describeSMTPStatus(451, err))
	return err
}

// rcpt validates and records one inbound envelope recipient.
func (session *Session) rcpt(to string) error {
	if !isValidEnvelopeRecipient(to) {
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 1, 1},
			Message:      "recipient not handled by this server",
		}
	}
	subscription, err := session.registry.Match(to)
	if err != nil || subscription == nil {
		return &smtp.SMTPError{
			Code:         550,
			EnhancedCode: smtp.EnhancedCode{5, 1, 1},
			Message:      "recipient not handled by this server",
		}
	}
	if subscription.InboundURL == "" {
		return &smtp.SMTPError{
			Code:         451,
			EnhancedCode: smtp.EnhancedCode{4, 3, 5},
			Message:      "recipient service is not configured",
		}
	}
	for _, existing := range session.recipients {
		if sameEmailAddress(existing.address, to) {
			return nil
		}
	}
	session.recipients = append(session.recipients, recipient{
		address:      to,
		subscription: subscription,
	})
	return nil
}

// Data reads one bounded message and returns the subscriber's SMTP accept/reject decision.
func (session *Session) Data(reader io.Reader) error {
	size, messageID, err := session.deliverData(reader)
	rcptList := make([]string, len(session.recipients))
	for i, current := range session.recipients {
		rcptList[i] = current.address
	}
	if err != nil {
		log.Printf(
			"%s C: DATA (%d bytes, from=%q, rcpts=%v) -> S: %s",
			session.prefix(),
			size,
			session.sender,
			rcptList,
			describeSMTPStatus(554, err),
		)
		return err
	}
	log.Printf(
		"%s C: DATA (%d bytes, from=%q, rcpts=%v) -> S: 250 2.0.0 OK: queued (msg_id=%q)",
		session.prefix(),
		size,
		session.sender,
		rcptList,
		messageID,
	)
	return nil
}

// deliverData reads, validates, and posts an inbound message to all matched subscribers.
func (session *Session) deliverData(reader io.Reader) (int, string, error) {
	if len(session.recipients) == 0 {
		return 0, "", &smtp.SMTPError{
			Code:         554,
			EnhancedCode: smtp.EnhancedCode{5, 5, 1},
			Message:      "no valid recipients",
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

	messageID := computeDeliveryID(session.sender, message)
	ctx, cancel := context.WithTimeout(context.Background(), deliveryTimeout)
	defer cancel()

	for _, currentRecipient := range session.recipients {
		response, err := session.client.Deliver(ctx, currentRecipient.subscription.InboundURL, backend.DeliveryRequest{
			Protocol:  "smtp",
			MessageID: messageID,
			Sender:    session.sender,
			Recipient: currentRecipient.address,
			Raw:       message,
		})
		if err != nil {
			var serviceError *backend.ServiceError
			if errors.As(err, &serviceError) && serviceError.StatusCode >= 400 && serviceError.StatusCode < 500 &&
				serviceError.StatusCode != 408 && serviceError.StatusCode != 429 {
				return len(message), messageID, &smtp.SMTPError{
					Code:         550,
					EnhancedCode: smtp.EnhancedCode{5, 7, 1},
					Message:      "recipient service rejected the message",
				}
			}
			return len(message), messageID, &smtp.SMTPError{
				Code:         451,
				EnhancedCode: smtp.EnhancedCode{4, 4, 2},
				Message:      "recipient service is temporarily unavailable",
			}
		}
		if !response.Accepted {
			return len(message), messageID, &smtp.SMTPError{
				Code:         550,
				EnhancedCode: smtp.EnhancedCode{5, 7, 1},
				Message:      sanitizeSMTPMessage(response.Message, "recipient service rejected the message"),
			}
		}
	}
	return len(message), messageID, nil
}

// Reset clears the transaction state before the client starts another message.
func (session *Session) Reset() {
	session.sender = ""
	session.recipients = nil
}

// Logout releases the current transaction state when the SMTP connection ends.
func (session *Session) Logout() error {
	session.Reset()
	if session.id > 0 {
		log.Printf("%s session closed", session.prefix())
	}
	return nil
}

// computeDeliveryID derives a deterministic 128-bit hex identifier from the envelope
// sender and RFC 5322 message bytes so all recipients in the same transaction and
// subsequent MTA retries of the same message share one stable message_id.
func computeDeliveryID(sender string, rawMessage []byte) string {
	digest := sha256.New()
	digest.Write([]byte(canonicalEmailKey(sender)))
	digest.Write([]byte{0})
	digest.Write(rawMessage)
	sum := digest.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// sanitizeSMTPMessage removes control characters and bounds subscriber text for safe SMTP replies.
func sanitizeSMTPMessage(message, fallback string) string {
	var cleaned strings.Builder
	for _, r := range strings.TrimSpace(message) {
		if r == '\r' || r == '\n' || r < 32 || r == 127 {
			cleaned.WriteByte(' ')
			continue
		}
		cleaned.WriteRune(r)
		if cleaned.Len() >= 240 {
			break
		}
	}
	result := strings.Join(strings.Fields(cleaned.String()), " ")
	if result == "" {
		return fallback
	}
	return result
}
