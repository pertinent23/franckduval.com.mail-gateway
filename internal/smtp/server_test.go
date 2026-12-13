package smtpserver

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	smtp "github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// TestSessionDeliversMessageToMatchedSubscriber checks routing and deterministic message_id across retries.
func TestSessionDeliversMessageToMatchedSubscriber(t *testing.T) {
	client := &testDeliveryClient{response: backend.DeliveryResponse{Accepted: true}}
	session := &Session{
		registry: testRegistry{subscription: &registry.Subscription{
			ID:         "billing",
			InboundURL: "https://subscriber.example.test/inbound",
		}},
		client: client,
	}

	if err := session.Mail("sender@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Rcpt("billing@example.test", nil); err != nil {
		t.Fatal(err)
	}
	message := "Subject: hello\r\n\r\nbody\r\n"
	if err := session.Data(strings.NewReader(message)); err != nil {
		t.Fatal(err)
	}
	firstDelivery := client.delivery()
	if firstDelivery.Sender != "sender@example.test" || firstDelivery.Recipient != "billing@example.test" {
		t.Fatalf("unexpected envelope: %#v", firstDelivery)
	}
	if string(firstDelivery.Raw) != message || firstDelivery.MessageID == "" {
		t.Fatalf("unexpected message delivery: %#v", firstDelivery)
	}

	// Simulate an MTA retry of the exact same message in a new transaction: message_id must match.
	session.Reset()
	if err := session.Mail("SENDER@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Rcpt("billing@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Data(strings.NewReader(message)); err != nil {
		t.Fatal(err)
	}
	retryDelivery := client.delivery()
	if retryDelivery.MessageID != firstDelivery.MessageID {
		t.Fatalf("retry MessageID = %q, want stable %q", retryDelivery.MessageID, firstDelivery.MessageID)
	}
}

// TestSessionRejectsUnknownRecipient checks unmatched email addresses return SMTP 550.
func TestSessionRejectsUnknownRecipient(t *testing.T) {
	session := &Session{
		registry: testRegistry{err: errors.New("no match")},
		client:   &testDeliveryClient{},
	}

	err := session.Rcpt("unknown@example.test", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
		t.Fatalf("Rcpt() error = %v, want SMTP 550", err)
	}
}

// TestSessionMapsTemporarySubscriberFailure checks backend failures become SMTP 451.
func TestSessionMapsTemporarySubscriberFailure(t *testing.T) {
	client := &testDeliveryClient{err: &backend.ServiceError{StatusCode: 503, Message: "unavailable"}}
	session := &Session{
		registry: testRegistry{subscription: &registry.Subscription{ID: "billing", InboundURL: "https://subscriber.test/inbound"}},
		client:   client,
	}
	if err := session.Mail("", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Rcpt("billing@example.test", nil); err != nil {
		t.Fatal(err)
	}

	err := session.Data(io.NopCloser(strings.NewReader("Subject: test\r\n\r\nbody")))
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 451 {
		t.Fatalf("Data() error = %v, want SMTP 451", err)
	}
}

// TestSMTPServerAcceptsProtocolTransactionAndRejectsOversizedWith552 exercises live SMTP transactions.
func TestSMTPServerAcceptsProtocolTransactionAndRejectsOversizedWith552(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	client := &testDeliveryClient{response: backend.DeliveryResponse{Accepted: true}}
	server := NewServer(testRegistry{subscription: &registry.Subscription{
		ID:         "billing",
		InboundURL: "https://subscriber.example.test/inbound",
	}}, client)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	connection, err := smtp.Dial(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.Hello("client.example.test"); err != nil {
		t.Fatal(err)
	}
	if err := connection.Mail("sender@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := connection.Rcpt("billing@example.test", nil); err != nil {
		t.Fatal(err)
	}
	message := "Subject: SMTP integration\r\n\r\nbody\r\n"
	data, err := connection.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(data, message); err != nil {
		t.Fatal(err)
	}
	if err := data.Close(); err != nil {
		t.Fatal(err)
	}
	delivery := client.delivery()
	if delivery.Recipient != "billing@example.test" || string(delivery.Raw) != message {
		t.Fatalf("unexpected delivered message: %#v", delivery)
	}

	// Verify messages > 25 MiB return permanent SMTP 552 instead of temporary 451.
	if err := connection.Mail("sender@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := connection.Rcpt("billing@example.test", nil); err != nil {
		t.Fatal(err)
	}
	oversizedData, err := connection.Data()
	if err != nil {
		t.Fatal(err)
	}
	oversizedLine := []byte(strings.Repeat("A", 78) + "\r\n")
	oversizedPayload := bytes.Repeat(oversizedLine, (maxMessageSize/len(oversizedLine))+10)
	_, _ = oversizedData.Write(oversizedPayload)
	err = oversizedData.Close()
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("oversized DATA Close() error = %v, want SMTP 552", err)
	}

	_ = connection.Quit()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after listener close = %v", err)
	}
}

// TestInboundSMTPDoesNotAdvertiseAuthentication keeps SMTP AUTH limited to submission listeners.
func TestInboundSMTPDoesNotAdvertiseAuthentication(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	server := NewServer(testRegistry{}, &testDeliveryClient{})
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	connection, err := smtp.Dial(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()

	if connection.SupportsAuth("PLAIN") {
		t.Fatal("inbound SMTP listener advertised AUTH PLAIN")
	}
	_ = connection.Quit()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after close = %v", err)
	}
}

// TestInboundSessionRejectsMalformedRecipientsAndDeduplicatesIDNVariants checks inbound RCPT hardening.
func TestInboundSessionRejectsMalformedRecipientsAndDeduplicatesIDNVariants(t *testing.T) {
	client := &testDeliveryClient{response: backend.DeliveryResponse{Accepted: true}}
	session := &Session{
		registry: testRegistry{subscription: &registry.Subscription{
			ID:         "catch-all",
			InboundURL: "https://subscriber.example.test/inbound",
		}},
		client: client,
	}
	if err := session.Mail("sender@bücher.example", nil); err != nil {
		t.Fatal(err)
	}
	for _, malformed := range []string{"", "no-domain", "@example.test", "user@", "a@b@example.test"} {
		var smtpErr *smtp.SMTPError
		if err := session.Rcpt(malformed, nil); !errors.As(err, &smtpErr) || smtpErr.Code != 550 {
			t.Fatalf("Rcpt(%q) error = %v, want SMTP 550", malformed, err)
		}
	}
	if err := session.Rcpt("Alice@bücher.example", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Rcpt("alice@XN--BCHER-KVA.EXAMPLE", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Data(strings.NewReader("Subject: hi\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	if gotCalls := client.callCount(); gotCalls != 1 {
		t.Fatalf("Deliver() call count = %d, want 1 deduplicated recipient", gotCalls)
	}
	firstID := client.delivery().MessageID

	session.Reset()
	if err := session.Mail("SENDER@XN--BCHER-KVA.EXAMPLE", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Rcpt("alice@bücher.example", nil); err != nil {
		t.Fatal(err)
	}
	if err := session.Data(strings.NewReader("Subject: hi\r\n\r\nbody\r\n")); err != nil {
		t.Fatal(err)
	}
	if retryID := client.delivery().MessageID; retryID != firstID {
		t.Fatalf("IDN sender retry MessageID = %q, want %q", retryID, firstID)
	}
}
