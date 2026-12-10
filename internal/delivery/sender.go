package delivery

import "context"

// Sender sends a validated outgoing message through its selected transport.
type Sender interface {
	Send(context.Context, Request) error
}
