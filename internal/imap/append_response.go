package imapserver

import "github.com/emersion/go-imap/v2"

// appendResponse is the UID assigned to a message appended to a mailbox.
type appendResponse struct {
	UIDValidity uint32   `json:"uid_validity"`
	UID         imap.UID `json:"uid"`
}
