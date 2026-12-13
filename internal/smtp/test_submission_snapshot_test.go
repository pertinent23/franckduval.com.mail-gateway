package smtpserver

import "github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"

// testSubmissionSnapshot captures one point-in-time view of testSubmissionClient state.
type testSubmissionSnapshot struct {
	authEndpoint string
	authProtocol string
	authEmail    string
	authUsername string
	authPassword string
	submitURL    string
	submission   backend.SubmissionRequest
}
