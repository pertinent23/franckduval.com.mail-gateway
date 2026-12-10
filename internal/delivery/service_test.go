package delivery

import (
	"context"
	"strings"
	"testing"
)

// TestSendRequiresExactlyOneRecipientAndABody checks required message constraints.
func TestSendRequiresExactlyOneRecipientAndABody(t *testing.T) {
	service := Service{}
	request := Request{
		Method: "smtp",
		Config: Config{SMTP: SMTPConfig{
			Host: "smtp.email.eu-frankfurt-1.oci.oraclecloud.com", Port: 587, Username: "user", Password: "secret",
		}},
		Data: Message{
			From: "sender@example.test", To: "first@example.test, second@example.test", Subject: "Hello", Text: "Message",
		},
	}
	if err := service.Send(context.Background(), request); err == nil {
		t.Fatal("Send() accepted multiple recipients")
	}

	request.Data.To = "recipient@example.test"
	request.Data.Text = ""
	if err := service.Send(context.Background(), request); err == nil {
		t.Fatal("Send() accepted a message without a body")
	}
}

// TestBuildMIMEMessageIncludesTextAndHTMLParts verifies multipart serialization and subject encoding.
func TestBuildMIMEMessageIncludesTextAndHTMLParts(t *testing.T) {
	message, err := buildMIMEMessage(Message{
		From: "sender@example.test", To: "recipient@example.test", Subject: "Héllo",
		Text: "plain text", HTML: "<b>html</b>",
	})
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(message)
	for _, expected := range []string{
		"Subject: =?UTF-8?q?H=C3=A9llo?=",
		"Content-Type: multipart/alternative;",
		"Content-Type: text/plain; charset=UTF-8",
		"plain text",
		"Content-Type: text/html; charset=UTF-8",
		"<b>html</b>",
	} {
		if !strings.Contains(serialized, expected) {
			t.Errorf("MIME message is missing %q:\n%s", expected, serialized)
		}
	}
}

// TestSendRejectsSubjectHeaderInjection rejects line breaks in message subjects.
func TestSendRejectsSubjectHeaderInjection(t *testing.T) {
	request := Request{
		Method: "unknown",
		Data: Message{
			From: "sender@example.test", To: "recipient@example.test",
			Subject: "Hello\r\nBcc: other@example.test", Text: "Message",
		},
	}
	if err := (Service{}).Send(context.Background(), request); err == nil {
		t.Fatal("Send() accepted a subject containing a header line")
	}
}

// TestSendRejectsNonOCISMTPHost blocks SMTP connections outside OCI Email Delivery.
func TestSendRejectsNonOCISMTPHost(t *testing.T) {
	request := Request{
		Method: "smtp",
		Config: Config{SMTP: SMTPConfig{Host: "localhost", Port: 587, Username: "user", Password: "secret"}},
		Data: Message{
			From: "sender@example.test", To: "recipient@example.test", Subject: "Hello", Text: "Message",
		},
	}
	if err := (Service{}).Send(context.Background(), request); err == nil {
		t.Fatal("Send() accepted a non-OCI SMTP host")
	}
}
