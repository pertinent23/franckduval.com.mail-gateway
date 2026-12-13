package delivery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

// sendSMTP transmits one message through OCI SMTP using authenticated STARTTLS.
func sendSMTP(ctx context.Context, config SMTPConfig, message Message) error {
	body, err := buildMIMEMessage(message)
	if err != nil {
		return err
	}
	address := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connect to SMTP server: %w", err)
	}
	defer connection.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return fmt.Errorf("set SMTP deadline: %w", err)
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = connection.SetDeadline(time.Now())
	})
	defer stopCancel()

	client, err := smtp.NewClient(connection, config.Host)
	if err != nil {
		return fmt.Errorf("start SMTP session: %w", err)
	}
	defer client.Close()
	if ok, _ := client.Extension("STARTTLS"); !ok {
		return errors.New("SMTP server does not support STARTTLS")
	}
	if err := client.StartTLS(&tls.Config{ServerName: config.Host, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("start SMTP TLS: %w", err)
	}
	if err := client.Auth(smtp.PlainAuth("", config.Username, config.Password, config.Host)); err != nil {
		return fmt.Errorf("authenticate to SMTP server: %w", err)
	}
	if err := client.Mail(message.From); err != nil {
		return fmt.Errorf("set SMTP sender: %w", err)
	}
	if err := client.Rcpt(message.To); err != nil {
		return fmt.Errorf("set SMTP recipient: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("start SMTP message data: %w", err)
	}
	if _, err := io.Copy(writer, bytes.NewReader(body)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish SMTP message: %w", err)
	}
	// Once DATA closes with 250 OK, OCI has accepted the message; ignore post-commit QUIT disconnects.
	_ = client.Quit()
	return nil
}

// buildMIMEMessage serializes text, HTML, or multipart-alternative email content
// with RFC 5322 required headers and quoted-printable line-length safety.
func buildMIMEMessage(message Message) ([]byte, error) {
	from, err := mail.ParseAddress(message.From)
	if err != nil {
		return nil, validationError(fmt.Errorf("parse sender address: %w", err))
	}
	to, err := mail.ParseAddress(message.To)
	if err != nil {
		return nil, validationError(fmt.Errorf("parse recipient address: %w", err))
	}
	msgID, err := generateHeaderMessageID(from.Address)
	if err != nil {
		return nil, fmt.Errorf("generate Message-ID header: %w", err)
	}

	var body bytes.Buffer
	body.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	body.WriteString("Message-ID: " + msgID + "\r\n")
	body.WriteString("From: " + from.String() + "\r\n")
	body.WriteString("To: " + to.String() + "\r\n")
	body.WriteString("Subject: " + mime.QEncoding.Encode("UTF-8", message.Subject) + "\r\n")
	body.WriteString("MIME-Version: 1.0\r\n")

	if message.Text != "" && message.HTML != "" {
		writer := multipart.NewWriter(&body)
		body.WriteString("Content-Type: multipart/alternative; boundary=" + writer.Boundary() + "\r\n\r\n")
		for _, part := range []mimeBodyPart{
			{contentType: "text/plain; charset=UTF-8", content: message.Text},
			{contentType: "text/html; charset=UTF-8", content: message.HTML},
		} {
			header := textproto.MIMEHeader{}
			header.Set("Content-Type", part.contentType)
			header.Set("Content-Transfer-Encoding", "quoted-printable")
			partWriter, err := writer.CreatePart(header)
			if err != nil {
				return nil, fmt.Errorf("create MIME body part: %w", err)
			}
			if err := writeQuotedPrintable(partWriter, part.content); err != nil {
				return nil, fmt.Errorf("write MIME body part: %w", err)
			}
		}
		if err := writer.Close(); err != nil {
			return nil, fmt.Errorf("close MIME message: %w", err)
		}
		return body.Bytes(), nil
	}

	if message.Text != "" {
		body.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		body.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		if err := writeQuotedPrintable(&body, message.Text); err != nil {
			return nil, fmt.Errorf("encode plain-text body: %w", err)
		}
		return body.Bytes(), nil
	}
	if message.HTML != "" {
		body.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
		body.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		if err := writeQuotedPrintable(&body, message.HTML); err != nil {
			return nil, fmt.Errorf("encode HTML body: %w", err)
		}
		return body.Bytes(), nil
	}
	return nil, validationError(errors.New("text or html body is required"))
}

// writeQuotedPrintable encodes text using quoted-printable with CRLF line breaks
// so every transmitted line satisfies RFC 5321's 998-octet maximum length.
func writeQuotedPrintable(destination io.Writer, content string) error {
	qpWriter := quotedprintable.NewWriter(destination)
	qpWriter.Binary = false
	if _, err := io.WriteString(qpWriter, normalizeCRLF(content)); err != nil {
		_ = qpWriter.Close()
		return err
	}
	return qpWriter.Close()
}

// generateHeaderMessageID builds an RFC 5322 Message-ID scoped to the sender domain.
func generateHeaderMessageID(fromAddress string) (string, error) {
	var randomBytes [16]byte
	if _, err := rand.Read(randomBytes[:]); err != nil {
		return "", err
	}
	domain := "mail-gateway"
	if at := strings.LastIndexByte(fromAddress, '@'); at >= 0 && at+1 < len(fromAddress) {
		domain = fromAddress[at+1:]
	}
	return "<" + hex.EncodeToString(randomBytes[:]) + "@" + domain + ">", nil
}

// normalizeCRLF converts all supported newline forms to RFC-compliant CRLF.
func normalizeCRLF(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}
