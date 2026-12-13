package smtpserver

import (
	"context"
	"sync"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
)

// testDeliveryClient records one delivery request and returns a configured result.
type testDeliveryClient struct {
	mu       sync.Mutex
	calls    int
	input    backend.DeliveryRequest
	response backend.DeliveryResponse
	err      error
}

// Deliver stores the request and returns the fixture response or error.
func (client *testDeliveryClient) Deliver(_ context.Context, _ string, input backend.DeliveryRequest) (backend.DeliveryResponse, error) {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.calls++
	client.input = input
	return client.response, client.err
}

// callCount returns the total number of Deliver invocations recorded.
func (client *testDeliveryClient) callCount() int {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.calls
}

// delivery returns a synchronized copy of the most recently recorded request.
func (client *testDeliveryClient) delivery() backend.DeliveryRequest {
	client.mu.Lock()
	defer client.mu.Unlock()
	return client.input
}
