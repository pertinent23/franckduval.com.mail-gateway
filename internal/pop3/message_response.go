package pop3

// MessageResponse wraps the message returned by RETR or TOP.
type MessageResponse struct {
	Message Message `json:"message"`
}
