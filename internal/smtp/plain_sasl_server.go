package smtpserver

import "github.com/emersion/go-sasl"

// plainSASLServer wraps go-sasl's PLAIN server so empty ("=") initial responses
// decoded by go-smtp as []byte{} trigger an empty 334 challenge per RFC 4954 §4.
type plainSASLServer struct {
	step  uint8
	inner sasl.Server
}

// Next normalizes a zero-length initial SASL response to nil before delegating to go-sasl.
func (server *plainSASLServer) Next(response []byte) ([]byte, bool, error) {
	if server.step == 0 {
		server.step = 1
		if len(response) == 0 {
			return server.inner.Next(nil)
		}
	}
	return server.inner.Next(response)
}
