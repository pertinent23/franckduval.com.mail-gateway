package smtpserver

import "github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"

// recipient retains the matched subscriber for one accepted SMTP envelope address.
type recipient struct {
	address      string
	subscription *registry.Subscription
}
