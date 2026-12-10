package imapserver

// expungeResponse contains the sequence numbers removed from the selected mailbox.
type expungeResponse struct {
	SequenceNumbers []uint32 `json:"sequence_numbers"`
}
