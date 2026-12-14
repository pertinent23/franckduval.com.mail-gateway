package imapserver

import (
	"context"

	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// Session keeps IMAP authentication and selected-mailbox state for one connection.
type Session struct {
	id         uint64
	conn       *imapserver.Conn
	remoteAddr string
	localAddr  string
	ctx        context.Context
	cancel     context.CancelFunc
	registry   SubscriptionLookup
	service    Service

	email        string
	subscription *registry.Subscription
	mailbox      string
	readOnly     bool
}
