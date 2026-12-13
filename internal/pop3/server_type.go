package pop3

import (
	"context"
	"net"
	"sync"
)

// Server accepts POP3 connections and delegates mailbox operations to subscribers.
type Server struct {
	matcher Matcher
	service Service
	config  Config

	mu        sync.Mutex
	listeners map[net.Listener]struct{}
	conns     map[net.Conn]context.CancelFunc
	wg        sync.WaitGroup
	closed    bool
}
