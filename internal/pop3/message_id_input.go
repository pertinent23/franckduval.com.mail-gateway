package pop3

// MessageIDInput identifies a mailbox message by its POP3 sequence number.
type MessageIDInput struct {
	ID int `json:"id"`
}

// DeleteInput is the same message identifier used for deletion-related operations.
type DeleteInput = MessageIDInput
