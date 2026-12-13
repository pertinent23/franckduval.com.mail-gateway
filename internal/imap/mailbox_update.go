package imapserver

import (
	"fmt"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
)

// mailboxUpdate represents one change returned by an IMAP mailbox poll.
type mailboxUpdate struct {
	Type           string      `json:"type"`
	SequenceNumber uint32      `json:"sequence_number"`
	UID            imap.UID    `json:"uid"`
	Flags          []imap.Flag `json:"flags"`
	Count          uint32      `json:"count"`
}

// writeUpdates applies subscriber changes to the protocol response writer.
func writeUpdates(writer *imapserver.UpdateWriter, updates []mailboxUpdate) error {
	for _, update := range updates {
		var err error
		switch update.Type {
		case "expunge":
			if update.SequenceNumber == 0 {
				continue
			}
			err = writer.WriteExpunge(update.SequenceNumber)
		case "flags":
			if update.SequenceNumber == 0 {
				continue
			}
			err = writer.WriteMessageFlags(update.SequenceNumber, update.UID, update.Flags)
		case "exists":
			err = writer.WriteNumMessages(update.Count)
		case "recent":
			err = writer.WriteNumRecent(update.Count)
		case "mailbox_flags":
			err = writer.WriteMailboxFlags(update.Flags)
		default:
			return fmt.Errorf("unknown IMAP update type %q", update.Type)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
