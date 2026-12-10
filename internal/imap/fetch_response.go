package imapserver

// fetchResponse wraps messages returned by an IMAP FETCH operation.
type fetchResponse struct {
	Messages []imapMessage `json:"messages"`
}
