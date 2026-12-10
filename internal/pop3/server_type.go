package pop3

// Server accepts POP3 connections and delegates mailbox operations to subscribers.
type Server struct {
	matcher Matcher
	service Service
	config  Config
}
