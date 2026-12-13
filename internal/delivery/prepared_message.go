package delivery

import (
	"net/mail"
	"time"
)

// preparedMessage holds the normalized, injection-checked representation of an outgoing email.
type preparedMessage struct {
	from               *mail.Address
	to                 []*mail.Address
	cc                 []*mail.Address
	bcc                []*mail.Address
	replyTo            []*mail.Address
	envelopeRecipients []string
	subject            string
	text               string
	html               string
	date               time.Time
	hasExplicitDate    bool
	messageID          string
	hasExplicitMsgID   bool
	inReplyTo          []string
	references         []string
	headers            map[string]string
	attachments        []Attachment
	rawMessage         []byte
}
