package pop3

import (
	"crypto/tls"
	"time"
)

// Config contains the TLS and timeout settings for the POP3 server.
type Config struct {
	TLSConfig    *tls.Config
	MaxLineSize  int
	IdleTimeout  time.Duration
	WriteTimeout time.Duration
}
