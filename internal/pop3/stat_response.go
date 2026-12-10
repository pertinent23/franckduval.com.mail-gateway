package pop3

// StatResponse reports the message count and total mailbox size.
type StatResponse struct {
	Count int   `json:"count"`
	Size  int64 `json:"size"`
}
