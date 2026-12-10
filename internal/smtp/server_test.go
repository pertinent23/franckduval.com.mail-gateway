package smtpserver

import (
	"errors"
	"io"
	"net"
	"strings"
	"testing"

	smtp "github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// TestSessionDeliversMessageToMatchedSubscriber checks routing and inbound payload construction.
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
	delivery := client.delivery()
	if delivery.Sender != "sender@example.test" || delivery.Recipient != "billing@example.test" {
		t.Fatalf("unexpected envelope: %#v", delivery)
	}
	if string(delivery.Raw) != message || delivery.MessageID == "" {
		t.Fatalf("unexpected message delivery: %#v", delivery)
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

// TestSMTPServerAcceptsProtocolTransaction exercises a complete SMTP message transaction.
func TestSMTPServerAcceptsProtocolTransaction(t *testing.T) {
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
	if err := connection.Quit(); err != nil {
		t.Fatal(err)
	}
	delivery := client.delivery()
	if delivery.Recipient != "billing@example.test" || string(delivery.Raw) != message {
		t.Fatalf("unexpected delivered message: %#v", delivery)
	}
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after listener close = %v", err)
	}
}
