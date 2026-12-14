package imapserver

import (
	"bufio"
	"bytes"
	"net/mail"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/emersion/go-message/textproto"
)

// imapMessage contains one fetched message in the subscriber callback format.
type imapMessage struct {
	SequenceNumber uint32      `json:"sequence_number"`
	UID            imap.UID    `json:"uid"`
	Flags          []imap.Flag `json:"flags"`
	InternalDate   time.Time   `json:"internal_date"`
	RFC822Size     int64       `json:"rfc822_size,omitempty"`
	Raw            []byte      `json:"raw_message"`
}

// writeMessage streams only the message fields requested by the IMAP client.
func writeMessage(writer *imapserver.FetchWriter, message imapMessage, options *imap.FetchOptions) error {
	if message.SequenceNumber == 0 {
		return nil
	}
	rawBytes := normalizeMessageCRLF(message.Raw)
	response := writer.CreateMessage(message.SequenceNumber)
	if options.UID {
		uid := message.UID
		if uid == 0 {
			uid = imap.UID(message.SequenceNumber)
		}
		response.WriteUID(uid)
	}
	if options.Flags || (hasNonPeekFetch(options) && message.Flags != nil) {
		response.WriteFlags(message.Flags)
	}
	if options.InternalDate {
		internalDate := message.InternalDate
		if internalDate.IsZero() {
			internalDate = extractMessageDateOrNow(rawBytes)
		}
		response.WriteInternalDate(internalDate)
	}
	if options.RFC822Size {
		size := message.RFC822Size
		if size <= 0 {
			size = int64(len(rawBytes))
		}
		response.WriteRFC822Size(size)
	}
	if options.Envelope {
		// ReadHeader returns any successfully parsed header fields even when a later line
		// is malformed; tolerate malformed headers so one broken message never wedges FETCH.
		header, _ := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(rawBytes)))
		response.WriteEnvelope(imapserver.ExtractEnvelope(header))
	}
	if options.BodyStructure != nil {
		structure := sanitizeBodyStructure(imapserver.ExtractBodyStructure(bytes.NewReader(rawBytes)))
		response.WriteBodyStructure(structure)
	}
	for _, section := range options.BodySection {
		data := imapserver.ExtractBodySection(bytes.NewReader(rawBytes), section)
		part := response.WriteBodySection(section, int64(len(data)))
		if _, err := part.Write(data); err != nil {
			part.Close()
			return err
		}
		if err := part.Close(); err != nil {
			return err
		}
	}
	for _, section := range options.BinarySection {
		data := imapserver.ExtractBinarySection(bytes.NewReader(rawBytes), section)
		part := response.WriteBinarySection(section, int64(len(data)))
		if _, err := part.Write(data); err != nil {
			part.Close()
			return err
		}
		if err := part.Close(); err != nil {
			return err
		}
	}
	for _, section := range options.BinarySectionSize {
		size := imapserver.ExtractBinarySectionSize(bytes.NewReader(rawBytes), section)
		response.WriteBinarySectionSize(section, size)
	}
	return response.Close()
}

// extractMessageDateOrNow derives an RFC 5322 Date header timestamp or falls back to current UTC time.
func extractMessageDateOrNow(raw []byte) time.Time {
	if len(raw) > 0 {
		if parsed, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
			if date, err := parsed.Header.Date(); err == nil && !date.IsZero() {
				return date
			}
		}
	}
	return time.Now().UTC()
}

// normalizeMessageCRLF upgrades bare LF or CR newlines to RFC 3501 CRLF while returning CRLF slices untouched.
func normalizeMessageCRLF(raw []byte) []byte {
	needsNormalization := false
	for index := 0; index < len(raw); index++ {
		if raw[index] == '\r' && (index+1 >= len(raw) || raw[index+1] != '\n') {
			needsNormalization = true
			break
		}
		if raw[index] == '\n' && (index == 0 || raw[index-1] != '\r') {
			needsNormalization = true
			break
		}
	}
	if !needsNormalization {
		return raw
	}
	var out bytes.Buffer
	out.Grow(len(raw) + 64)
	for index := 0; index < len(raw); index++ {
		switch raw[index] {
		case '\r':
			out.WriteString("\r\n")
			if index+1 < len(raw) && raw[index+1] == '\n' {
				index++
			}
		case '\n':
			out.WriteString("\r\n")
		default:
			out.WriteByte(raw[index])
		}
	}
	return out.Bytes()
}

// hasNonPeekFetch reports whether FETCH accessed body content without .PEEK,
// which implicitly sets \Seen and should emit updated FLAGS (RFC 3501 §6.4.5).
func hasNonPeekFetch(options *imap.FetchOptions) bool {
	for _, section := range options.BodySection {
		if !section.Peek {
			return true
		}
	}
	for _, section := range options.BinarySection {
		if !section.Peek {
			return true
		}
	}
	return false
}

// sanitizeBodyStructure guarantees valid non-empty MIME types and non-empty multipart
// child lists so go-imap's wire encoder never panics on malformed messages.
func sanitizeBodyStructure(structure imap.BodyStructure) imap.BodyStructure {
	switch part := structure.(type) {
	case *imap.BodyStructureMultiPart:
		if len(part.Children) == 0 {
			return fallbackSinglePart()
		}
		for i, child := range part.Children {
			part.Children[i] = sanitizeBodyStructure(child)
		}
		if part.Subtype == "" {
			part.Subtype = "mixed"
		}
		if part.Extended == nil {
			part.Extended = &imap.BodyStructureMultiPartExt{}
		}
		return part
	case *imap.BodyStructureSinglePart:
		if part == nil {
			return fallbackSinglePart()
		}
		if part.Type == "" {
			part.Type = "text"
		}
		if part.Subtype == "" {
			if part.Type == "text" {
				part.Subtype = "plain"
			} else {
				part.Subtype = "octet-stream"
			}
		}
		if part.Type == "text" && part.Text == nil {
			part.Text = &imap.BodyStructureText{}
		}
		if part.MessageRFC822 != nil && part.MessageRFC822.BodyStructure != nil {
			part.MessageRFC822.BodyStructure = sanitizeBodyStructure(part.MessageRFC822.BodyStructure)
		}
		if part.Extended == nil {
			part.Extended = &imap.BodyStructureSinglePartExt{}
		}
		return part
	default:
		return fallbackSinglePart()
	}
}

// fallbackSinglePart returns a minimal valid text/plain body structure for malformed messages.
func fallbackSinglePart() *imap.BodyStructureSinglePart {
	return &imap.BodyStructureSinglePart{
		Type:     "text",
		Subtype:  "plain",
		Text:     &imap.BodyStructureText{},
		Extended: &imap.BodyStructureSinglePartExt{},
	}
}
