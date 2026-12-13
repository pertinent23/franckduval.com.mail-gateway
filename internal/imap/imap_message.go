package imapserver

import (
	"bufio"
	"bytes"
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
	response := writer.CreateMessage(message.SequenceNumber)
	if options.UID && message.UID > 0 {
		response.WriteUID(message.UID)
	}
	if options.Flags || (hasNonPeekFetch(options) && message.Flags != nil) {
		response.WriteFlags(message.Flags)
	}
	if options.InternalDate {
		response.WriteInternalDate(message.InternalDate)
	}
	if options.RFC822Size {
		size := message.RFC822Size
		if size <= 0 {
			size = int64(len(message.Raw))
		}
		response.WriteRFC822Size(size)
	}
	if options.Envelope {
		// ReadHeader returns any successfully parsed header fields even when a later line
		// is malformed; tolerate malformed headers so one broken message never wedges FETCH.
		header, _ := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(message.Raw)))
		response.WriteEnvelope(imapserver.ExtractEnvelope(header))
	}
	if options.BodyStructure != nil {
		structure := sanitizeBodyStructure(imapserver.ExtractBodyStructure(bytes.NewReader(message.Raw)))
		response.WriteBodyStructure(structure)
	}
	for _, section := range options.BodySection {
		data := imapserver.ExtractBodySection(bytes.NewReader(message.Raw), section)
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
		data := imapserver.ExtractBinarySection(bytes.NewReader(message.Raw), section)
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
		size := imapserver.ExtractBinarySectionSize(bytes.NewReader(message.Raw), section)
		response.WriteBinarySectionSize(section, size)
	}
	return response.Close()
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
