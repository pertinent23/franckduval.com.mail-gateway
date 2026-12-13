package smtpserver

import "github.com/emersion/go-smtp"

// loginSASLServer implements the two-step SASL LOGIN challenge-response mechanism.
type loginSASLServer struct {
	username     string
	step         uint8
	authenticate func(username, password string) error
}

// Next advances the SASL LOGIN state machine, handling empty ("=") initial responses per RFC 4954 §4.
func (server *loginSASLServer) Next(response []byte) ([]byte, bool, error) {
	switch server.step {
	case 0:
		server.step = 1
		if len(response) > 0 {
			server.username = string(response)
			server.step = 2
			return []byte("Password:"), false, nil
		}
		return []byte("Username:"), false, nil
	case 1:
		server.username = string(response)
		server.step = 2
		return []byte("Password:"), false, nil
	case 2:
		server.step = 3
		return nil, true, server.authenticate(server.username, string(response))
	default:
		return nil, true, smtp.ErrAuthFailed
	}
}
