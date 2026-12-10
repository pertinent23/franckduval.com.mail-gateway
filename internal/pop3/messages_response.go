package pop3

// MessagesResponse wraps mailbox entries returned by LIST or UIDL.
type MessagesResponse struct {
	Messages []MessageSummary `json:"messages"`
}
