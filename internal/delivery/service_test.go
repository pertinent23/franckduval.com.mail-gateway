package delivery

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"strings"
	"testing"
)

// TestSendRequiresAtLeastOneRecipientBoundedTo50AndABody checks recipient and body constraints.
func TestSendRequiresAtLeastOneRecipientBoundedTo50AndABody(t *testing.T) {
	service := Service{}
	request := Request{
		Method: "smtp",
		Config: Config{SMTP: SMTPConfig{
			Host: "smtp.email.eu-frankfurt-1.oci.oraclecloud.com", Port: 587, Username: "user", Password: "secret",
		}},
		Data: Message{
			From: "sender@example.test", Subject: "Hello", Text: "Message",
		},
	}
	err := service.Send(context.Background(), request)
	var validationErr *ValidationError
	if err == nil || !errors.As(err, &validationErr) {
		t.Fatalf("Send() without recipients err = %v, want ValidationError", err)
	}

	var tooMany StringList
	for i := 0; i < 51; i++ {
		tooMany = append(tooMany, fmt.Sprintf("user%d@example.test", i))
	}
	request.Data.To = tooMany
	err = service.Send(context.Background(), request)
	if err == nil || !errors.As(err, &validationErr) {
		t.Fatalf("Send() >50 recipients err = %v, want ValidationError", err)
	}

	request.Data.To = nil
	request.Data.Bcc = StringList{"hidden@example.test"}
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
		From:       "Franck Duval <sender@example.test>",
		To:         StringList{"Alice <alice@example.test>", "bob@example.test"},
		Cc:         StringList{"Carol <carol@example.test>"},
		Bcc:        StringList{"secret-bcc@example.test"},
		ReplyTo:    StringList{"reply@example.test"},
		Subject:    "Héllo",
		Text:       "plain text",
		HTML:       "<b>html</b>" + longHTML,
		Date:       "2026-12-13T22:00:00Z",
		MessageID:  "custom-id@example.test",
		InReplyTo:  StringList{"parent-id@example.test"},
		References: StringList{"<root-id@example.test>", "parent-id@example.test"},
		Headers: map[string]string{
			"X-Custom-Tag":     "order-123",
			"List-Unsubscribe": "<mailto:unsubscribe@example.test>",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(message)
	for _, expected := range []string{
		"Date: Sun, 13 Dec 2026 22:00:00 +0000",
		"Message-ID: <custom-id@example.test>",
		`"Franck Duval" <sender@example.test>`,
		`"Alice" <alice@example.test>, <bob@example.test>`,
		`Cc: "Carol" <carol@example.test>`,
		"Reply-To: <reply@example.test>",
		"In-Reply-To: <parent-id@example.test>",
		"References: <root-id@example.test> <parent-id@example.test>",
		"X-Custom-Tag: order-123",
		"List-Unsubscribe: <mailto:unsubscribe@example.test>",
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
	if strings.Contains(strings.ToLower(serialized), "secret-bcc@example.test") ||
		strings.Contains(strings.ToLower(serialized), "\r\nbcc:") {
		t.Fatalf("MIME message leaked Bcc recipient into headers:\n%s", serialized)
	}
	for _, line := range bytes.Split(message, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("MIME line length %d exceeds RFC 5321 998-octet limit", len(line))
		}
	}
}

// TestBuildMIMEMessageSupportsInlineAndMultipleAttachments verifies multipart/mixed + multipart/related.
func TestBuildMIMEMessageSupportsInlineAndMultipleAttachments(t *testing.T) {
	pdfBytes := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte{0x00, 0x7f, 0xff, 0x42}, 100)...)
	csvBytes := []byte("id,amount\n1,42.50\n2,99.00\n")
	pngBytes := []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}

	raw, err := buildMIMEMessage(Message{
		From:    "sender@example.test",
		To:      StringList{"recipient@example.test"},
		Subject: "Documents joints",
		Text:    "Bonjour",
		HTML:    `<p>Bonjour <img src="cid:logo@example.test"></p>`,
		Attachments: []Attachment{
			{Filename: "logo.png", ContentType: "image/png", ContentID: "logo@example.test", Content: pngBytes},
			{Filename: "invoice.pdf", ContentType: "application/pdf", Content: pdfBytes},
			{Filename: "rapport-été.csv", Content: csvBytes},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(raw, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("MIME line length %d exceeds RFC 5321 998-octet limit", len(line))
		}
	}

	parsed, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mediaType, params, err := mime.ParseMediaType(parsed.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/mixed" {
		t.Fatalf("top-level Content-Type = (%q, %v), want multipart/mixed", mediaType, err)
	}

	mixedReader := multipart.NewReader(parsed.Body, params["boundary"])

	// Part 1: nested multipart/related wrapping multipart/alternative + inline logo.png.
	relatedPart, err := mixedReader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	relatedType, relatedParams, err := mime.ParseMediaType(relatedPart.Header.Get("Content-Type"))
	if err != nil || relatedType != "multipart/related" {
		t.Fatalf("first part Content-Type = (%q, %v), want multipart/related", relatedType, err)
	}
	relatedReader := multipart.NewReader(relatedPart, relatedParams["boundary"])
	altContainer, err := relatedReader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(altContainer.Header.Get("Content-Type"), "multipart/alternative") {
		t.Fatalf("related first child = %q, want multipart/alternative", altContainer.Header.Get("Content-Type"))
	}
	inlineLogo, err := relatedReader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if gotCID := inlineLogo.Header.Get("Content-Id"); gotCID != "<logo@example.test>" {
		t.Fatalf("inline Content-ID = %q, want <logo@example.test>", gotCID)
	}

	// Part 2: invoice.pdf attachment.
	att1, err := mixedReader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	disp1, dispParams1, err := mime.ParseMediaType(att1.Header.Get("Content-Disposition"))
	if err != nil || disp1 != "attachment" || dispParams1["filename"] != "invoice.pdf" {
		t.Fatalf("attachment 1 Content-Disposition = (%q, %#v, %v)", disp1, dispParams1, err)
	}
	decoded1, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, att1))
	if err != nil || !bytes.Equal(decoded1, pdfBytes) {
		t.Fatalf("attachment 1 decoded length = %d err = %v, want exact PDF bytes", len(decoded1), err)
	}

	// Part 3: UTF-8 filename rapport-été.csv attachment.
	att2, err := mixedReader.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	disp2, dispParams2, err := mime.ParseMediaType(att2.Header.Get("Content-Disposition"))
	if err != nil || disp2 != "attachment" || dispParams2["filename"] != "rapport-été.csv" {
		t.Fatalf("attachment 2 Content-Disposition = (%q, %#v, %v)", disp2, dispParams2, err)
	}
	decoded2, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, att2))
	if err != nil || !bytes.Equal(decoded2, csvBytes) {
		t.Fatalf("attachment 2 decoded = %q err = %v, want exact CSV bytes", decoded2, err)
	}
}

// TestOCIMappingSupportsStructuredAndRawMessages verifies OCI SubmitEmailDetails and SubmitRawEmail mapping.
func TestOCIMappingSupportsStructuredAndRawMessages(t *testing.T) {
	prepared, err := prepareMessage(Message{
		From:       "Franck <sender@example.test>",
		To:         StringList{"Alice <alice@example.test>"},
		Cc:         StringList{"cc@example.test"},
		Bcc:        StringList{"bcc@example.test"},
		ReplyTo:    StringList{"reply@example.test"},
		Subject:    "Structured OCI",
		Text:       "Body",
		InReplyTo:  StringList{"<msg-1@example.test>"},
		References: StringList{"<msg-0@example.test>", "<msg-1@example.test>"},
		Headers:    map[string]string{"X-Tag": "v1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	details := buildOCISubmitEmailDetails("ocid1.compartment.oc1..example", prepared)
	if *details.Sender.SenderAddress.Name != "Franck" ||
		len(details.Recipients.To) != 1 || len(details.Recipients.Cc) != 1 || len(details.Recipients.Bcc) != 1 ||
		len(details.ReplyTo) != 1 || details.HeaderFields["In-Reply-To"] != "<msg-1@example.test>" ||
		details.HeaderFields["X-Tag"] != "v1" {
		t.Fatalf("unexpected SubmitEmailDetails: %#v", details)
	}

	rawInput := []byte("From: sender@example.test\r\nTo: recipient@example.test\r\nSubject: Raw\r\n\r\nHello\r\n")
	rawPrepared, err := prepareMessage(Message{
		From:       "sender@example.test",
		To:         StringList{"recipient@example.test"},
		Bcc:        StringList{"bcc@example.test"},
		RawMessage: rawInput,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawReq, err := buildOCIRawEmailRequest("ocid1.compartment.oc1..example", rawPrepared, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rawReq.Recipients) != 2 || rawReq.Recipients[1] != "bcc@example.test" {
		t.Fatalf("raw envelope recipients = %#v, want [recipient@example.test bcc@example.test]", rawReq.Recipients)
	}
	bodyReader, isBinary := rawReq.BinaryRequestBody()
	if !isBinary || bodyReader == nil || !bodyReader.Seekable() {
		t.Fatalf("SubmitRawEmailRequest BinaryRequestBody seekable = %v", bodyReader != nil && bodyReader.Seekable())
	}
	httpReq, err := rawReq.HTTPRequest(http.MethodPost, "/actions/submitRawEmail", bodyReader, nil)
	if err != nil {
		t.Fatal(err)
	}
	httpBody, err := io.ReadAll(httpReq.Body)
	if err != nil || !bytes.Equal(httpBody, rawInput) {
		t.Fatalf("SubmitRawEmail HTTP body = %q err=%v, want exact raw_message", httpBody, err)
	}
}

// TestSendValidatesHeadersAttachmentsAndRawConflicts rejects malformed or conflicting inputs.
func TestSendValidatesHeadersAttachmentsAndRawConflicts(t *testing.T) {
	invalidMessages := []Message{
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", Headers: map[string]string{"Bcc": "evil@example.test"}},
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", Headers: map[string]string{"X-Bad": "line1\r\nline2"}},
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", MessageID: "not-an-id"},
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", Date: "not-a-date"},
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", RawMessage: []byte("Subject: x\r\n\r\nhi")},
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", Attachments: []Attachment{{Filename: "../secret.txt", Content: []byte("x")}}},
		{From: "sender@example.test", To: StringList{"r@example.test"}, Subject: "Hi", Text: "B", Attachments: []Attachment{{Filename: "a.txt", Disposition: "bogus", Content: []byte("x")}}},
	}
	for _, invalid := range invalidMessages {
		request := Request{
			Method: "smtp",
			Config: Config{SMTP: SMTPConfig{
				Host: "smtp.email.eu-frankfurt-1.oci.oraclecloud.com", Port: 587, Username: "u", Password: "p",
			}},
			Data: invalid,
		}
		var validationErr *ValidationError
		if err := (Service{}).Send(context.Background(), request); !errors.As(err, &validationErr) {
			t.Fatalf("Send(%#v) err = %v, want ValidationError", invalid, err)
		}
	}
}

// TestSendRejectsSubjectHeaderInjection rejects line breaks in message subjects.
func TestSendRejectsSubjectHeaderInjection(t *testing.T) {
	request := Request{
		Method: "unknown",
		Data: Message{
			From: "sender@example.test", To: StringList{"recipient@example.test"},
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
				From: "sender@example.test", To: StringList{"recipient@example.test"}, Subject: "Hello", Text: "Message",
			},
		}
		var validationErr *ValidationError
		if err := (Service{}).Send(context.Background(), request); !errors.As(err, &validationErr) {
			t.Fatalf("Send(%q) err = %v, want ValidationError", badHost, err)
		}
	}
}

// TestBuildMIMEMessageFoldsLongHeadersAndNormalizesLFRawMessage checks 998-octet folding and LF->CRLF raw mode.
func TestBuildMIMEMessageFoldsLongHeadersAndNormalizesLFRawMessage(t *testing.T) {
	var recipients StringList
	for index := 0; index < 40; index++ {
		recipients = append(recipients, fmt.Sprintf("Destinataire %02d <user%02d@franckduval.com>", index, index))
	}
	var references StringList
	for index := 0; index < 25; index++ {
		references = append(references, fmt.Sprintf("<thread-message-%02d-abcdef012345@franckduval.com>", index))
	}
	longUTF8Subject := strings.Repeat("Vérification approfondie des en-têtes accentués — ", 10)

	serialized, err := buildMIMEMessage(Message{
		From:       "Franck Duval <contact@franckduval.com>",
		To:         recipients,
		Subject:    longUTF8Subject,
		References: references,
		Text:       "Corps du message",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(serialized, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("folded MIME header/body line length %d exceeds 998 octets: %q", len(line), line)
		}
	}
	parsed, err := mail.ReadMessage(bytes.NewReader(serialized))
	if err != nil {
		t.Fatal(err)
	}
	decodedSubject, err := (&mime.WordDecoder{}).DecodeHeader(parsed.Header.Get("Subject"))
	if err != nil || decodedSubject != longUTF8Subject {
		t.Fatalf("decoded folded Subject = (%q, %v), want exact %q", decodedSubject, err, longUTF8Subject)
	}
	parsedTo, err := parsed.Header.AddressList("To")
	if err != nil || len(parsedTo) != 40 {
		t.Fatalf("parsed folded To count = (%d, %v), want 40", len(parsedTo), err)
	}

	// Unbreakable >998-octet single ASCII header token must fail validation cleanly.
	_, err = buildMIMEMessage(Message{
		From:    "contact@franckduval.com",
		To:      StringList{"dest@franckduval.com"},
		Subject: strings.Repeat("X", 1050),
		Text:    "Body",
	})
	var validationErr *ValidationError
	if !errors.As(err, &validationErr) {
		t.Fatalf("unbreakable >998-octet Subject error = %v, want ValidationError", err)
	}

	// LF-only raw_message must be normalized to CRLF for OCI SubmitRawEmail compatibility.
	lfRaw := []byte("From: contact@franckduval.com\nTo: dest@franckduval.com\nSubject: LF test\n\nBonjour\n")
	rawPrepared, err := prepareMessage(Message{
		From:       "contact@franckduval.com",
		To:         StringList{"dest@franckduval.com"},
		RawMessage: lfRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(rawPrepared.rawMessage, []byte("\r\n\r\nBonjour\r\n")) {
		t.Fatalf("LF raw_message was not normalized to CRLF: %q", rawPrepared.rawMessage)
	}
}
