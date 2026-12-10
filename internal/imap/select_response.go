package imapserver

import "github.com/emersion/go-imap/v2"

// selectResponse is the subscriber's mailbox selection result.
type selectResponse struct {
	Flags             []imap.Flag `json:"flags"`
	PermanentFlags    []imap.Flag `json:"permanent_flags"`
	NumMessages       uint32      `json:"num_messages"`
	FirstUnseenSeqNum uint32      `json:"first_unseen_seq_num"`
	NumRecent         uint32      `json:"num_recent"`
	UIDNext           imap.UID    `json:"uid_next"`
	UIDValidity       uint32      `json:"uid_validity"`
	ReadOnly          bool        `json:"read_only"`
}
