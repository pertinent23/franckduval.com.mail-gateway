package delivery

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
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
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// preferredHeaderLineLen is RFC 5322 §2.1.1's recommended 78-character header fold target.
	preferredHeaderLineLen = 78
	// maxSMTPHeaderLineLen is RFC 5321 §4.5.3.1.6's 998-octet maximum physical line length.
	maxSMTPHeaderLineLen = 998
)

// sendSMTP transmits one message (to all To, Cc, and Bcc recipients) through OCI SMTP over STARTTLS.
func sendSMTP(ctx context.Context, config SMTPConfig, prepared preparedMessage) error {
	body, err := serializePreparedMIME(prepared)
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
	if err := client.Mail(prepared.from.Address); err != nil {
		return fmt.Errorf("set SMTP sender: %w", err)
	}
	for _, recipient := range prepared.envelopeRecipients {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("set SMTP recipient %s: %w", recipient, err)
		}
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

// buildMIMEMessage validates and serializes a Message into RFC 5322 MIME bytes.
func buildMIMEMessage(message Message) ([]byte, error) {
	prepared, err := prepareMessage(message)
	if err != nil {
		return nil, validationError(err)
	}
	return serializePreparedMIME(prepared)
}

// serializePreparedMIME renders a validated preparedMessage into RFC 5322 MIME bytes,
// keeping Bcc addresses strictly envelope-only so they are never exposed in headers.
func serializePreparedMIME(prepared preparedMessage) ([]byte, error) {
	if len(prepared.rawMessage) > 0 {
		return prepared.rawMessage, nil
	}

	var body bytes.Buffer
	if err := writeFoldedHeader(&body, "Date", prepared.date.Format(time.RFC1123Z)); err != nil {
		return nil, err
	}
	if err := writeFoldedHeader(&body, "Message-ID", prepared.messageID); err != nil {
		return nil, err
	}
	if err := writeFoldedHeader(&body, "From", prepared.from.String()); err != nil {
		return nil, err
	}
	if len(prepared.to) > 0 {
		if err := writeAddressListHeader(&body, "To", prepared.to); err != nil {
			return nil, err
		}
	}
	if len(prepared.cc) > 0 {
		if err := writeAddressListHeader(&body, "Cc", prepared.cc); err != nil {
			return nil, err
		}
	}
	if len(prepared.replyTo) > 0 {
		if err := writeAddressListHeader(&body, "Reply-To", prepared.replyTo); err != nil {
			return nil, err
		}
	}
	if len(prepared.inReplyTo) > 0 {
		if err := writeFoldedHeader(&body, "In-Reply-To", strings.Join(prepared.inReplyTo, " ")); err != nil {
			return nil, err
		}
	}
	if len(prepared.references) > 0 {
		if err := writeFoldedHeader(&body, "References", strings.Join(prepared.references, " ")); err != nil {
			return nil, err
		}
	}
	if len(prepared.headers) > 0 {
		keys := make([]string, 0, len(prepared.headers))
		for key := range prepared.headers {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if err := writeFoldedHeader(&body, key, mime.QEncoding.Encode("UTF-8", prepared.headers[key])); err != nil {
				return nil, err
			}
		}
	}
	if err := writeFoldedHeader(&body, "Subject", mime.QEncoding.Encode("UTF-8", prepared.subject)); err != nil {
		return nil, err
	}
	body.WriteString("MIME-Version: 1.0\r\n")

	inlineParts, regularAttachments := splitAttachmentsByDisposition(prepared.attachments)

	switch {
	case len(inlineParts) == 0 && len(regularAttachments) == 0:
		if err := writeTopLevelBody(&body, prepared.text, prepared.html); err != nil {
			return nil, err
		}
	case len(regularAttachments) == 0:
		// Only inline parts (e.g. cid images): top-level multipart/related.
		relatedWriter := multipart.NewWriter(&body)
		body.WriteString("Content-Type: multipart/related; boundary=" + relatedWriter.Boundary() + "\r\n\r\n")
		if err := writeBodyPartIntoMultipart(relatedWriter, prepared.text, prepared.html); err != nil {
			return nil, err
		}
		for _, inlinePart := range inlineParts {
			if err := writeAttachmentPart(relatedWriter, inlinePart); err != nil {
				return nil, err
			}
		}
		if err := relatedWriter.Close(); err != nil {
			return nil, fmt.Errorf("close multipart/related message: %w", err)
		}
	default:
		// Regular attachments (optionally combined with inline parts): top-level multipart/mixed.
		mixedWriter := multipart.NewWriter(&body)
		body.WriteString("Content-Type: multipart/mixed; boundary=" + mixedWriter.Boundary() + "\r\n\r\n")
		if len(inlineParts) > 0 {
			if err := writeRelatedIntoMixed(mixedWriter, prepared.text, prepared.html, inlineParts); err != nil {
				return nil, err
			}
		} else {
			if err := writeBodyPartIntoMultipart(mixedWriter, prepared.text, prepared.html); err != nil {
				return nil, err
			}
		}
		for _, attachment := range regularAttachments {
			if err := writeAttachmentPart(mixedWriter, attachment); err != nil {
				return nil, err
			}
		}
		if err := mixedWriter.Close(); err != nil {
			return nil, fmt.Errorf("close multipart/mixed message: %w", err)
		}
	}

	if body.Len() > (maxOutgoingMessageBytes*4)/3+1<<20 {
		return nil, validationError(errors.New("encoded MIME message exceeds size limit"))
	}
	return body.Bytes(), nil
}

// writeAddressListHeader formats and folds an RFC 5322 comma-separated address list header.
func writeAddressListHeader(body *bytes.Buffer, name string, addresses []*mail.Address) error {
	line := name + ": "
	for index, addr := range addresses {
		entry := addr.String()
		if index < len(addresses)-1 {
			entry += ","
		}
		if index == 0 {
			lastLine, err := foldSpaceSeparatedInto(body, name, line, entry)
			if err != nil {
				return err
			}
			line = lastLine
			continue
		}
		if len(line)+1+len(entry) <= preferredHeaderLineLen {
			line += " " + entry
			continue
		}
		body.WriteString(line + "\r\n")
		lastLine, err := foldSpaceSeparatedInto(body, name, " ", entry)
		if err != nil {
			return err
		}
		line = lastLine
	}
	body.WriteString(line + "\r\n")
	return nil
}

// writeFoldedHeader writes one RFC 5322 header field, folding at whitespace so lines stay within 998 octets.
func writeFoldedHeader(body *bytes.Buffer, name, value string) error {
	lastLine, err := foldSpaceSeparatedInto(body, name, name+": ", value)
	if err != nil {
		return err
	}
	body.WriteString(lastLine + "\r\n")
	return nil
}

// foldSpaceSeparatedInto appends intermediate CRLF-folded lines to body and returns the final line.
func foldSpaceSeparatedInto(body *bytes.Buffer, headerName, prefix, value string) (string, error) {
	if len(prefix)+len(value) <= preferredHeaderLineLen {
		return prefix + value, nil
	}
	parts := strings.Split(value, " ")
	current := prefix + parts[0]
	if len(current) > maxSMTPHeaderLineLen {
		return "", validationError(fmt.Errorf("header %q exceeds RFC 5322 maximum line length", headerName))
	}
	for index := 1; index < len(parts); index++ {
		part := parts[index]
		if len(current)+1+len(part) <= preferredHeaderLineLen || (part == "" && len(current)+1 <= maxSMTPHeaderLineLen) {
			current += " " + part
			continue
		}
		body.WriteString(current + "\r\n")
		current = " " + part
		if len(current) > maxSMTPHeaderLineLen {
			return "", validationError(fmt.Errorf("header %q exceeds RFC 5322 maximum line length", headerName))
		}
	}
	return current, nil
}

// splitAttachmentsByDisposition separates inline parts from standard downloadable attachments.
func splitAttachmentsByDisposition(attachments []Attachment) (inlineParts, regular []Attachment) {
	for _, current := range attachments {
		if current.Disposition == "inline" {
			inlineParts = append(inlineParts, current)
		} else {
			regular = append(regular, current)
		}
	}
	return inlineParts, regular
}

// writeRelatedIntoMixed embeds a multipart/related entity (body + inline cid assets) inside multipart/mixed.
func writeRelatedIntoMixed(mixedWriter *multipart.Writer, textContent, htmlContent string, inlineParts []Attachment) error {
	var nested bytes.Buffer
	relatedWriter := multipart.NewWriter(&nested)
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", "multipart/related; boundary="+relatedWriter.Boundary())
	partWriter, err := mixedWriter.CreatePart(header)
	if err != nil {
		return fmt.Errorf("create nested multipart/related part: %w", err)
	}
	if err := writeBodyPartIntoMultipart(relatedWriter, textContent, htmlContent); err != nil {
		return err
	}
	for _, inlinePart := range inlineParts {
		if err := writeAttachmentPart(relatedWriter, inlinePart); err != nil {
			return err
		}
	}
	if err := relatedWriter.Close(); err != nil {
		return fmt.Errorf("close nested multipart/related part: %w", err)
	}
	if _, err := partWriter.Write(nested.Bytes()); err != nil {
		return fmt.Errorf("write nested multipart/related part: %w", err)
	}
	return nil
}

// writeTopLevelBody writes single-part or multipart/alternative content when there are no attachments.
func writeTopLevelBody(body *bytes.Buffer, textContent, htmlContent string) error {
	if textContent != "" && htmlContent != "" {
		altWriter := multipart.NewWriter(body)
		body.WriteString("Content-Type: multipart/alternative; boundary=" + altWriter.Boundary() + "\r\n\r\n")
		return writeAlternativeParts(altWriter, textContent, htmlContent)
	}
	if textContent != "" {
		body.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		body.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
		return writeQuotedPrintable(body, textContent)
	}
	body.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	body.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	return writeQuotedPrintable(body, htmlContent)
}

// writeBodyPartIntoMultipart writes the text/HTML body as the first entity inside a parent multipart container.
func writeBodyPartIntoMultipart(parentWriter *multipart.Writer, textContent, htmlContent string) error {
	if textContent != "" && htmlContent != "" {
		var nested bytes.Buffer
		altWriter := multipart.NewWriter(&nested)
		altHeader := textproto.MIMEHeader{}
		altHeader.Set("Content-Type", "multipart/alternative; boundary="+altWriter.Boundary())
		partWriter, err := parentWriter.CreatePart(altHeader)
		if err != nil {
			return fmt.Errorf("create nested multipart/alternative part: %w", err)
		}
		if err := writeAlternativeParts(altWriter, textContent, htmlContent); err != nil {
			return err
		}
		if _, err := partWriter.Write(nested.Bytes()); err != nil {
			return fmt.Errorf("write nested multipart/alternative part: %w", err)
		}
		return nil
	}

	contentType := "text/plain; charset=UTF-8"
	content := textContent
	if textContent == "" {
		contentType = "text/html; charset=UTF-8"
		content = htmlContent
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", contentType)
	header.Set("Content-Transfer-Encoding", "quoted-printable")
	partWriter, err := parentWriter.CreatePart(header)
	if err != nil {
		return fmt.Errorf("create body part: %w", err)
	}
	return writeQuotedPrintable(partWriter, content)
}

// writeAlternativeParts writes text/plain and text/html parts into altWriter and closes it.
func writeAlternativeParts(altWriter *multipart.Writer, textContent, htmlContent string) error {
	for _, part := range []mimeBodyPart{
		{contentType: "text/plain; charset=UTF-8", content: textContent},
		{contentType: "text/html; charset=UTF-8", content: htmlContent},
	} {
		header := textproto.MIMEHeader{}
		header.Set("Content-Type", part.contentType)
		header.Set("Content-Transfer-Encoding", "quoted-printable")
		partWriter, err := altWriter.CreatePart(header)
		if err != nil {
			return fmt.Errorf("create MIME body part: %w", err)
		}
		if err := writeQuotedPrintable(partWriter, part.content); err != nil {
			return fmt.Errorf("write MIME body part: %w", err)
		}
	}
	if err := altWriter.Close(); err != nil {
		return fmt.Errorf("close MIME alternative part: %w", err)
	}
	return nil
}

// writeAttachmentPart appends one RFC 2183 / RFC 2045 base64-encoded regular or inline attachment part.
func writeAttachmentPart(parentWriter *multipart.Writer, attachment Attachment) error {
	contentType := mime.FormatMediaType(attachment.ContentType, map[string]string{
		"name": attachment.Filename,
	})
	if contentType == "" {
		contentType = attachment.ContentType
	}
	dispositionType := attachment.Disposition
	if dispositionType == "" {
		dispositionType = "attachment"
	}
	disposition := mime.FormatMediaType(dispositionType, map[string]string{
		"filename": attachment.Filename,
	})
	if disposition == "" {
		disposition = dispositionType
	}

	header := textproto.MIMEHeader{}
	header.Set("Content-Type", contentType)
	header.Set("Content-Disposition", disposition)
	if attachment.ContentID != "" {
		header.Set("Content-ID", attachment.ContentID)
	}
	header.Set("Content-Transfer-Encoding", "base64")
	partWriter, err := parentWriter.CreatePart(header)
	if err != nil {
		return fmt.Errorf("create attachment MIME part: %w", err)
	}
	return writeWrappedBase64(partWriter, attachment.Content)
}

// writeWrappedBase64 encodes binary data in 76-character CRLF-terminated base64 lines (RFC 2045 §6.8).
func writeWrappedBase64(destination io.Writer, data []byte) error {
	const rawBytesPerLine = 57 // 57 raw bytes encode to exactly 76 base64 characters.
	var encodedLine [78]byte
	for offset := 0; offset < len(data); offset += rawBytesPerLine {
		end := offset + rawBytesPerLine
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]
		encodedLen := base64.StdEncoding.EncodedLen(len(chunk))
		base64.StdEncoding.Encode(encodedLine[:encodedLen], chunk)
		encodedLine[encodedLen] = '\r'
		encodedLine[encodedLen+1] = '\n'
		if _, err := destination.Write(encodedLine[:encodedLen+2]); err != nil {
			return err
		}
	}
	return nil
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
