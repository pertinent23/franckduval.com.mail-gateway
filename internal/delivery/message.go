package delivery

// Message describes an outgoing email with full addressing, threading, custom headers,
// attachments, or a pre-built RFC 5322 raw_message payload.
type Message struct {
	From        string            `json:"from"`
	To          StringList        `json:"to,omitempty"`
	Cc          StringList        `json:"cc,omitempty"`
	Bcc         StringList        `json:"bcc,omitempty"`
	ReplyTo     StringList        `json:"reply_to,omitempty"`
	Subject     string            `json:"subject,omitempty"`
	Text        string            `json:"text,omitempty"`
	HTML        string            `json:"html,omitempty"`
	Date        string            `json:"date,omitempty"`
	MessageID   string            `json:"message_id,omitempty"`
	InReplyTo   StringList        `json:"in_reply_to,omitempty"`
	References  StringList        `json:"references,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	Attachments []Attachment      `json:"attachments,omitempty"`
	RawMessage  []byte            `json:"raw_message,omitempty"`
}
