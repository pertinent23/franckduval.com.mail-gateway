package delivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/mail"
	"net/textproto"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// maxOutgoingMessageBytes bounds total outgoing message and attachment size (25 MiB).
	maxOutgoingMessageBytes = 25 << 20
	// maxOutgoingRecipients matches OCI Email Delivery's 50-recipient limit across To, Cc, and Bcc.
	maxOutgoingRecipients = 50
)

// reservedHeaders lists structural or security-critical RFC 5322 headers that cannot be overridden via Headers.
var reservedHeaders = map[string]struct{}{
	"from":                      {},
	"sender":                    {},
	"to":                        {},
	"cc":                        {},
	"bcc":                       {},
	"reply-to":                  {},
	"subject":                   {},
	"date":                      {},
	"message-id":                {},
	"in-reply-to":               {},
	"references":                {},
	"mime-version":              {},
	"content-type":              {},
	"content-transfer-encoding": {},
	"content-disposition":       {},
	"content-id":                {},
	"dkim-signature":            {},
	"domainkey-signature":       {},
	"received":                  {},
	"return-path":               {},
}

// Service validates and sends outgoing email requests.
type Service struct{}

// Send validates a message and delivers it through the requested OCI transport.
func (Service) Send(ctx context.Context, request Request) error {
	prepared, err := prepareMessage(request.Data)
	if err != nil {
		return validationError(err)
	}

	switch request.Method {
	case "smtp":
		host := strings.ToLower(strings.TrimSpace(request.Config.SMTP.Host))
		if !isValidOCISMTPHost(host) {
			return validationError(errors.New("smtp host must be an OCI Email Delivery endpoint"))
		}
		if request.Config.SMTP.Port != 587 || request.Config.SMTP.Username == "" || request.Config.SMTP.Password == "" {
			return validationError(errors.New("smtp port 587, username, and password are required"))
		}
		request.Config.SMTP.Host = host
		return sendSMTP(ctx, request.Config.SMTP, prepared)
	case "http":
		if request.Config.HTTP.TenancyOCID == "" || request.Config.HTTP.UserOCID == "" ||
			request.Config.HTTP.Region == "" || request.Config.HTTP.Fingerprint == "" ||
			request.Config.HTTP.PrivateKey == "" || request.Config.HTTP.CompartmentOCID == "" {
			return validationError(errors.New("OCI tenancy_ocid, user_ocid, region, fingerprint, private_key, and compartment_ocid are required"))
		}
		return sendOCI(ctx, request.Config.HTTP, prepared)
	default:
		return validationError(errors.New("method must be either http or smtp"))
	}
}

// prepareMessage validates all addressing, headers, body content, attachments, or raw MIME bytes.
func prepareMessage(message Message) (preparedMessage, error) {
	from, err := parseSingleAddress(message.From)
	if err != nil {
		return preparedMessage{}, fmt.Errorf("invalid from address: %w", err)
	}
	toList, err := parseAddressList("to", message.To)
	if err != nil {
		return preparedMessage{}, err
	}
	ccList, err := parseAddressList("cc", message.Cc)
	if err != nil {
		return preparedMessage{}, err
	}
	bccList, err := parseAddressList("bcc", message.Bcc)
	if err != nil {
		return preparedMessage{}, err
	}
	totalRecipients := len(toList) + len(ccList) + len(bccList)
	if totalRecipients == 0 {
		return preparedMessage{}, errors.New("at least one recipient in to, cc, or bcc is required")
	}
	if totalRecipients > maxOutgoingRecipients {
		return preparedMessage{}, fmt.Errorf("total recipients across to, cc, and bcc must not exceed %d", maxOutgoingRecipients)
	}
	envelopeRecipients := collectEnvelopeRecipients(toList, ccList, bccList)

	if len(message.RawMessage) > 0 {
		normalizedRaw, err := validateAndNormalizeRawMessage(message)
		if err != nil {
			return preparedMessage{}, err
		}
		return preparedMessage{
			from:               from,
			to:                 toList,
			cc:                 ccList,
			bcc:                bccList,
			envelopeRecipients: envelopeRecipients,
			rawMessage:         normalizedRaw,
		}, nil
	}

	replyToList, err := parseAddressList("reply_to", message.ReplyTo)
	if err != nil {
		return preparedMessage{}, err
	}
	if strings.ContainsAny(message.Subject, "\r\n\x00") {
		return preparedMessage{}, errors.New("subject must not contain line breaks or control characters")
	}
	if strings.TrimSpace(message.Subject) == "" {
		return preparedMessage{}, errors.New("subject is required")
	}
	if message.Text == "" && message.HTML == "" {
		return preparedMessage{}, errors.New("text or html body is required")
	}

	msgDate, explicitDate, err := parseMessageDate(message.Date)
	if err != nil {
		return preparedMessage{}, err
	}
	msgID, explicitMsgID, err := normalizeOptionalMessageID(message.MessageID, from.Address)
	if err != nil {
		return preparedMessage{}, fmt.Errorf("invalid message_id: %w", err)
	}
	inReplyTo, err := normalizeMessageIDList("in_reply_to", message.InReplyTo)
	if err != nil {
		return preparedMessage{}, err
	}
	references, err := normalizeMessageIDList("references", message.References)
	if err != nil {
		return preparedMessage{}, err
	}
	customHeaders, err := validateCustomHeaders(message.Headers)
	if err != nil {
		return preparedMessage{}, err
	}
	normalizedAttachments, err := normalizeAttachments(message.Attachments)
	if err != nil {
		return preparedMessage{}, err
	}
	if estimatedSize := len(message.Text) + len(message.HTML) + totalAttachmentBytes(normalizedAttachments); estimatedSize > maxOutgoingMessageBytes {
		return preparedMessage{}, fmt.Errorf("message exceeds maximum size of %d bytes", maxOutgoingMessageBytes)
	}

	prepared := preparedMessage{
		from:               from,
		to:                 toList,
		cc:                 ccList,
		bcc:                bccList,
		replyTo:            replyToList,
		envelopeRecipients: envelopeRecipients,
		subject:            message.Subject,
		text:               message.Text,
		html:               message.HTML,
		date:               msgDate,
		hasExplicitDate:    explicitDate,
		messageID:          msgID,
		hasExplicitMsgID:   explicitMsgID,
		inReplyTo:          inReplyTo,
		references:         references,
		headers:            customHeaders,
		attachments:        normalizedAttachments,
	}
	if err := validatePreparedHeaders(prepared); err != nil {
		return preparedMessage{}, err
	}
	return prepared, nil
}

// validatePreparedHeaders ensures all folded RFC 5322 headers satisfy the 998-octet line limit across transports.
func validatePreparedHeaders(prepared preparedMessage) error {
	var scratch bytes.Buffer
	checks := []struct {
		name  string
		value string
	}{
		{name: "Message-ID", value: prepared.messageID},
		{name: "From", value: prepared.from.String()},
		{name: "Subject", value: mime.QEncoding.Encode("UTF-8", prepared.subject)},
	}
	for _, check := range checks {
		scratch.Reset()
		if err := writeFoldedHeader(&scratch, check.name, check.value); err != nil {
			return err
		}
	}
	for key, value := range prepared.headers {
		scratch.Reset()
		if err := writeFoldedHeader(&scratch, key, mime.QEncoding.Encode("UTF-8", value)); err != nil {
			return err
		}
	}
	return nil
}

// validateAndNormalizeRawMessage ensures raw_message is valid CRLF RFC 5322 data within 998-octet line bounds.
func validateAndNormalizeRawMessage(message Message) ([]byte, error) {
	if message.Subject != "" || message.Text != "" || message.HTML != "" ||
		len(message.ReplyTo) > 0 || message.Date != "" || message.MessageID != "" ||
		len(message.InReplyTo) > 0 || len(message.References) > 0 ||
		len(message.Headers) > 0 || len(message.Attachments) > 0 {
		return nil, errors.New("raw_message cannot be combined with structured subject, body, headers, or attachments")
	}
	normalized := normalizeRawBytesCRLF(message.RawMessage)
	if len(normalized) > maxOutgoingMessageBytes {
		return nil, fmt.Errorf("raw_message exceeds maximum size of %d bytes", maxOutgoingMessageBytes)
	}
	for _, line := range bytes.Split(normalized, []byte("\r\n")) {
		if len(line) > maxSMTPHeaderLineLen {
			return nil, errors.New("raw_message contains a line exceeding 998 octets")
		}
	}
	if _, err := mail.ReadMessage(bytes.NewReader(normalized)); err != nil {
		return nil, fmt.Errorf("invalid RFC 5322 raw_message: %w", err)
	}
	return normalized, nil
}

// normalizeRawBytesCRLF converts bare LF or CR line breaks to CRLF while returning already-CRLF slices untouched.
func normalizeRawBytesCRLF(raw []byte) []byte {
	needsNormalization := false
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\r' && (i+1 >= len(raw) || raw[i+1] != '\n') {
			needsNormalization = true
			break
		}
		if raw[i] == '\n' && (i == 0 || raw[i-1] != '\r') {
			needsNormalization = true
			break
		}
	}
	if !needsNormalization {
		return raw
	}
	var out bytes.Buffer
	out.Grow(len(raw) + 64)
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '\r':
			out.WriteString("\r\n")
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
		case '\n':
			out.WriteString("\r\n")
		default:
			out.WriteByte(raw[i])
		}
	}
	return out.Bytes()
}

// parseAddressList parses a StringList where each element may contain one or comma-separated RFC 5322 addresses.
func parseAddressList(field string, values StringList) ([]*mail.Address, error) {
	if len(values) == 0 {
		return nil, nil
	}
	var parsed []*mail.Address
	for _, entry := range values {
		if strings.ContainsAny(entry, "\r\n\x00") {
			return nil, fmt.Errorf("invalid %s address: must not contain line breaks", field)
		}
		if strings.TrimSpace(entry) == "" {
			return nil, fmt.Errorf("invalid %s address: empty address", field)
		}
		addresses, err := mail.ParseAddressList(entry)
		if err != nil || len(addresses) == 0 {
			return nil, fmt.Errorf("invalid %s address %q", field, entry)
		}
		for _, address := range addresses {
			if err := validateParsedAddress(address); err != nil {
				return nil, fmt.Errorf("invalid %s address: %w", field, err)
			}
			parsed = append(parsed, address)
		}
	}
	return parsed, nil
}

// parseSingleAddress validates one RFC 5322 address (with optional UTF-8 display name).
func parseSingleAddress(value string) (*mail.Address, error) {
	if strings.ContainsAny(value, "\r\n\x00") {
		return nil, errors.New("address must not contain line breaks")
	}
	addresses, err := mail.ParseAddressList(value)
	if err != nil {
		return nil, err
	}
	if len(addresses) != 1 {
		return nil, errors.New("exactly one email address is required")
	}
	if err := validateParsedAddress(addresses[0]); err != nil {
		return nil, err
	}
	return addresses[0], nil
}

// validateParsedAddress checks that an parsed mail.Address has a single printable-ASCII addr-spec.
func validateParsedAddress(address *mail.Address) error {
	if address == nil || address.Address == "" || strings.ContainsAny(address.Address, ",;") {
		return errors.New("invalid email address")
	}
	if strings.ContainsAny(address.Name, "\r\n\x00") {
		return errors.New("display name must not contain control characters")
	}
	parts := strings.Split(address.Address, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return errors.New("email address must contain one local part and one domain")
	}
	for _, char := range address.Address {
		if char <= 32 || char > 126 {
			return errors.New("email address must contain printable ASCII characters only")
		}
	}
	return nil
}

// collectEnvelopeRecipients deduplicates bare addresses across To, Cc, and Bcc while preserving order.
func collectEnvelopeRecipients(groups ...[]*mail.Address) []string {
	seen := make(map[string]struct{})
	var recipients []string
	for _, group := range groups {
		for _, addr := range group {
			key := strings.ToLower(addr.Address)
			if _, exists := seen[key]; exists {
				continue
			}
			seen[key] = struct{}{}
			recipients = append(recipients, addr.Address)
		}
	}
	return recipients
}

// parseMessageDate parses an optional RFC3339 or RFC 5322 date string, defaulting to current UTC time.
func parseMessageDate(raw string) (time.Time, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return time.Now().UTC(), false, nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return time.Time{}, false, errors.New("date must not contain line breaks")
	}
	if parsed, err := time.Parse(time.RFC3339, trimmed); err == nil {
		return parsed, true, nil
	}
	if parsed, err := mail.ParseDate(trimmed); err == nil {
		return parsed, true, nil
	}
	return time.Time{}, false, errors.New("invalid date: expected RFC3339 or RFC5322 timestamp")
}

// normalizeOptionalMessageID validates an explicit Message-ID or generates a new RFC 5322 Message-ID.
func normalizeOptionalMessageID(raw, senderAddress string) (string, bool, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		generated, err := generateHeaderMessageID(senderAddress)
		return generated, false, err
	}
	normalized, err := normalizeMessageIDToken(trimmed)
	if err != nil {
		return "", false, err
	}
	return normalized, true, nil
}

// normalizeMessageIDList validates a list of RFC 5322 Message-IDs (accepting space-separated tokens too).
func normalizeMessageIDList(field string, values StringList) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}
	var ids []string
	for _, entry := range values {
		if strings.ContainsAny(entry, "\r\n\x00") {
			return nil, fmt.Errorf("invalid %s: must not contain line breaks", field)
		}
		tokens := strings.Fields(entry)
		if len(tokens) == 0 {
			return nil, fmt.Errorf("invalid %s: empty message ID", field)
		}
		for _, token := range tokens {
			normalized, err := normalizeMessageIDToken(token)
			if err != nil {
				return nil, fmt.Errorf("invalid %s %q: %w", field, token, err)
			}
			ids = append(ids, normalized)
		}
	}
	return ids, nil
}

// normalizeMessageIDToken ensures a single Message-ID is enclosed in angle brackets and contains local@domain.
func normalizeMessageIDToken(token string) (string, error) {
	trimmed := strings.TrimSpace(token)
	trimmed = strings.TrimPrefix(trimmed, "<")
	trimmed = strings.TrimSuffix(trimmed, ">")
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n\x00<>") {
		return "", errors.New("message ID contains invalid characters")
	}
	at := strings.IndexByte(trimmed, '@')
	if at <= 0 || at >= len(trimmed)-1 || strings.Contains(trimmed[at+1:], "@") {
		return "", errors.New("message ID must have the form local@domain")
	}
	for _, char := range trimmed {
		if char <= 32 || char > 126 {
			return "", errors.New("message ID must contain printable ASCII characters only")
		}
	}
	return "<" + trimmed + ">", nil
}

// validateCustomHeaders checks custom header names and values against injection and reserved header collisions.
func validateCustomHeaders(headers map[string]string) (map[string]string, error) {
	if len(headers) == 0 {
		return nil, nil
	}
	normalized := make(map[string]string, len(headers))
	seenLower := make(map[string]struct{}, len(headers))

	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		value := headers[key]
		trimmedKey := strings.TrimSpace(key)
		if trimmedKey == "" || trimmedKey != key {
			return nil, fmt.Errorf("invalid header name %q", key)
		}
		for _, char := range trimmedKey {
			if char <= 32 || char > 126 || char == ':' {
				return nil, fmt.Errorf("invalid header name %q", key)
			}
		}
		lowerKey := strings.ToLower(trimmedKey)
		if _, reserved := reservedHeaders[lowerKey]; reserved {
			return nil, fmt.Errorf("header %q is reserved; use the dedicated message field instead", key)
		}
		if _, duplicate := seenLower[lowerKey]; duplicate {
			return nil, fmt.Errorf("duplicate custom header %q", key)
		}
		if strings.ContainsAny(value, "\r\n\x00") {
			return nil, fmt.Errorf("header %q value must not contain line breaks or NUL", key)
		}
		seenLower[lowerKey] = struct{}{}
		canonicalKey := textproto.CanonicalMIMEHeaderKey(trimmedKey)
		normalized[canonicalKey] = strings.TrimSpace(value)
	}
	return normalized, nil
}

// normalizeAttachments validates filenames, dispositions, Content-IDs, content types, and binary payloads.
func normalizeAttachments(attachments []Attachment) ([]Attachment, error) {
	if len(attachments) == 0 {
		return nil, nil
	}
	normalized := make([]Attachment, len(attachments))
	for index, current := range attachments {
		filename := strings.TrimSpace(current.Filename)
		if filename == "" {
			return nil, fmt.Errorf("attachment %d filename is required", index+1)
		}
		if strings.ContainsAny(filename, "\r\n\x00/\\") || filename == "." || filename == ".." {
			return nil, fmt.Errorf("attachment %d filename contains invalid characters", index+1)
		}
		if len(current.Content) == 0 {
			return nil, fmt.Errorf("attachment %d content is required", index+1)
		}
		contentType, err := resolveAttachmentContentType(filename, current.ContentType, current.Content)
		if err != nil {
			return nil, fmt.Errorf("attachment %d content_type: %w", index+1, err)
		}
		contentID, err := normalizeContentID(current.ContentID)
		if err != nil {
			return nil, fmt.Errorf("attachment %d content_id: %w", index+1, err)
		}
		disposition := strings.ToLower(strings.TrimSpace(current.Disposition))
		switch disposition {
		case "":
			if contentID != "" {
				disposition = "inline"
			} else {
				disposition = "attachment"
			}
		case "attachment", "inline":
		default:
			return nil, fmt.Errorf("attachment %d disposition must be attachment or inline", index+1)
		}
		normalized[index] = Attachment{
			Filename:    filename,
			ContentType: contentType,
			Disposition: disposition,
			ContentID:   contentID,
			Content:     current.Content,
		}
	}
	return normalized, nil
}

// normalizeContentID validates and wraps an optional MIME Content-ID in angle brackets.
func normalizeContentID(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	trimmed = strings.TrimPrefix(trimmed, "<")
	trimmed = strings.TrimSuffix(trimmed, ">")
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n\x00<>") {
		return "", errors.New("contains invalid characters")
	}
	for _, char := range trimmed {
		if char <= 32 || char > 126 {
			return "", errors.New("must contain printable ASCII characters only")
		}
	}
	return "<" + trimmed + ">", nil
}

// resolveAttachmentContentType validates an explicit MIME media type or infers one safely.
func resolveAttachmentContentType(filename, declaredType string, content []byte) (string, error) {
	declaredType = strings.TrimSpace(declaredType)
	if declaredType != "" {
		if strings.ContainsAny(declaredType, "\r\n\x00") {
			return "", errors.New("must not contain control characters")
		}
		mediaType, _, err := mime.ParseMediaType(declaredType)
		if err != nil || mediaType == "" || !strings.Contains(mediaType, "/") {
			return "", errors.New("invalid MIME media type")
		}
		return mediaType, nil
	}
	if ext := filepath.Ext(filename); ext != "" {
		if byExt := mime.TypeByExtension(ext); byExt != "" {
			if mediaType, _, err := mime.ParseMediaType(byExt); err == nil && mediaType != "" {
				return mediaType, nil
			}
		}
	}
	detected := http.DetectContentType(content)
	if mediaType, _, err := mime.ParseMediaType(detected); err == nil && mediaType != "" {
		return mediaType, nil
	}
	return "application/octet-stream", nil
}

// totalAttachmentBytes sums the raw byte lengths of all attachments.
func totalAttachmentBytes(attachments []Attachment) int {
	total := 0
	for _, current := range attachments {
		total += len(current.Content)
	}
	return total
}

// validationError wraps err as a request validation failure.
func validationError(err error) error {
	return &ValidationError{Err: err}
}

// isValidOCISMTPHost checks that host matches smtp.email.<region>.oci.oraclecloud.com.
func isValidOCISMTPHost(host string) bool {
	const (
		prefix = "smtp.email."
		suffix = ".oci.oraclecloud.com"
	)
	if !strings.HasPrefix(host, prefix) || !strings.HasSuffix(host, suffix) {
		return false
	}
	region := host[len(prefix) : len(host)-len(suffix)]
	if len(region) == 0 || len(region) > 63 || region[0] == '-' || region[len(region)-1] == '-' {
		return false
	}
	for _, char := range region {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
}
