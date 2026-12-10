package imapserver

import (
	"bufio"
	"bytes"
	"fmt"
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
	Raw            []byte      `json:"raw_message"`
}

// writeMessage streams only the message fields requested by the IMAP client.
func writeMessage(writer *imapserver.FetchWriter, message imapMessage, options *imap.FetchOptions) error {
	response := writer.CreateMessage(message.SequenceNumber)
	if options.UID {
		response.WriteUID(message.UID)
	}
	if options.Flags {
		response.WriteFlags(message.Flags)
	}
	if options.InternalDate {
		response.WriteInternalDate(message.InternalDate)
	}
	if options.RFC822Size {
		response.WriteRFC822Size(int64(len(message.Raw)))
	}
	if options.Envelope {
		header, err := textproto.ReadHeader(bufio.NewReader(bytes.NewReader(message.Raw)))
		if err != nil {
			return fmt.Errorf("parse message header for IMAP ENVELOPE: %w", err)
		}
		response.WriteEnvelope(imapserver.ExtractEnvelope(header))
	}
	if options.BodyStructure != nil {
		response.WriteBodyStructure(imapserver.ExtractBodyStructure(bytes.NewReader(message.Raw)))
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
