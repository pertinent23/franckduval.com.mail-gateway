package delivery

import (
	"bytes"
	"context"
	"errors"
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
	err := service.Send(context.Background(), request)
	var validationErr *ValidationError
	if err == nil || !errors.As(err, &validationErr) {
		t.Fatalf("Send() multi-recipient err = %v, want ValidationError", err)
	}

	request.Data.To = "recipient@example.test"
	request.Data.Text = ""
	err = service.Send(context.Background(), request)
	if err == nil || !errors.As(err, &validationErr) {
		t.Fatalf("Send() empty body err = %v, want ValidationError", err)
	}
}

// TestBuildMIMEMessageIncludesHeadersAndWrapsLongLines verifies RFC 5322 headers and 998-byte line safety.
func TestBuildMIMEMessageIncludesHeadersAndWrapsLongLines(t *testing.T) {
	longHTML := "<p>" + strings.Repeat("a", 2500) + "</p>"
	message, err := buildMIMEMessage(Message{
		From: "sender@example.test", To: "recipient@example.test", Subject: "Héllo",
		Text: "plain text", HTML: "<b>html</b>" + longHTML,
	})
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(message)
	for _, expected := range []string{
		"Date: ",
		"Message-ID: <",
		"@example.test>",
		"Subject: =?UTF-8?q?H=C3=A9llo?=",
		"Content-Type: multipart/alternative;",
		"Content-Type: text/plain; charset=UTF-8",
		"Content-Transfer-Encoding: quoted-printable",
		"plain text",
		"Content-Type: text/html; charset=UTF-8",
		"<b>html</b>",
	} {
		if !strings.Contains(serialized, expected) {
			t.Errorf("MIME message is missing %q:\n%s", expected, serialized)
		}
	}
	for _, line := range bytes.Split(message, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("MIME line length %d exceeds RFC 5321 998-octet limit", len(line))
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
	var validationErr *ValidationError
	if err := (Service{}).Send(context.Background(), request); !errors.As(err, &validationErr) {
		t.Fatalf("Send() header injection err = %v, want ValidationError", err)
	}
}

// TestSendRejectsNonOCISMTPHost blocks SMTP connections outside regional OCI Email Delivery endpoints.
func TestSendRejectsNonOCISMTPHost(t *testing.T) {
	for _, badHost := range []string{
		"localhost",
		"smtp.email..oci.oraclecloud.com",
		"smtp.email.sub.domain.oci.oraclecloud.com",
	} {
		request := Request{
			Method: "smtp",
			Config: Config{SMTP: SMTPConfig{Host: badHost, Port: 587, Username: "user", Password: "secret"}},
			Data: Message{
				From: "sender@example.test", To: "recipient@example.test", Subject: "Hello", Text: "Message",
			},
		}
		var validationErr *ValidationError
		if err := (Service{}).Send(context.Background(), request); !errors.As(err, &validationErr) {
			t.Fatalf("Send(%q) err = %v, want ValidationError", badHost, err)
		}
	}
}
