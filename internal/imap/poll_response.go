package imapserver

// pollResponse contains mailbox changes since the last poll.
type pollResponse struct {
	Updates []mailboxUpdate `json:"updates"`
}
