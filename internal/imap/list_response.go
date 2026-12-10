package imapserver

// listResponse contains the mailbox entries returned by a subscriber.
type listResponse struct {
	Mailboxes []listMailbox `json:"mailboxes"`
}
