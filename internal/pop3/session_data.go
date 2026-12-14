package pop3

import (
	"bufio"
	"context"
	"net"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// session tracks authentication, the selected subscription, and pending deletions.
type session struct {
	id         uint64
	remoteAddr string
	localAddr  string
	lastCmd    string
	server     *Server
	conn       net.Conn
	reader     *bufio.Reader
	writer     *bufio.Writer
	ctx        context.Context
	user       string
	sub        *registry.Subscription
	auth       bool
	tlsActive  bool
	deleted    map[int]int64
}
