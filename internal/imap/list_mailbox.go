package imapserver

import "github.com/emersion/go-imap/v2"

// listMailbox is one mailbox entry returned by a subscriber LIST operation.
type listMailbox struct {
	Name       string             `json:"name"`
	Delimiter  string             `json:"delimiter"`
	Attributes []imap.MailboxAttr `json:"attributes"`
	Status     *statusData        `json:"status"`
}
