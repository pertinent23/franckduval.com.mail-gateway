package pop3

// Message contains a mailbox entry and its raw RFC 5322 bytes.
type Message struct {
	ID   int    `json:"id"`
	UID  string `json:"uid"`
	Size int64  `json:"size"`
	Raw  []byte `json:"raw"`
}
