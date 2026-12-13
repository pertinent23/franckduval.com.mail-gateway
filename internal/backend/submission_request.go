package backend

// SubmissionRequest is an authenticated SMTP message sent to a subscriber endpoint.
type SubmissionRequest struct {
	Protocol   string   `json:"protocol"`
	Email      string   `json:"email"`
	MessageID  string   `json:"message_id"`
	Sender     string   `json:"sender"`
	Recipients []string `json:"recipients"`
	Raw        []byte   `json:"raw_message"`
}
