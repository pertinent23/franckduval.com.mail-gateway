package pop3

// MessageSummary describes one mailbox entry returned by LIST or UIDL.
type MessageSummary struct {
	ID   int    `json:"id"`
	UID  string `json:"uid"`
	Size int64  `json:"size"`
}
