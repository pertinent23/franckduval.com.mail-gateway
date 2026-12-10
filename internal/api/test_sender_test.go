package api

import (
	"context"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
)

// testSender records one outgoing request and optionally simulates delivery failure.
type testSender struct {
	request delivery.Request
	err     error
}

// Send stores the request and returns the fixture's configured result.
func (sender *testSender) Send(_ context.Context, request delivery.Request) error {
	sender.request = request
	return sender.err
}
