package smtpserver

import (
	"context"
	"sync"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
)

// testSubmissionClient records authentication and outbound submission callbacks for tests.
type testSubmissionClient struct {
	mu           sync.Mutex
	authEndpoint string
	authProtocol string
	authEmail    string
	authUsername string
	authPassword string
	submitURL    string
	submission   backend.SubmissionRequest
	response     backend.DeliveryResponse
	authErr      error
	submitErr    error
}

// Authenticate records the auth callback parameters and returns the configured fixture error.
func (client *testSubmissionClient) Authenticate(
	_ context.Context,
	endpoint, protocol, email, username, password string,
) error {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.authEndpoint = endpoint
	client.authProtocol = protocol
	client.authEmail = email
	client.authUsername = username
	client.authPassword = password
	return client.authErr
}

// Submit records the outbound submission callback parameters and returns the fixture result.
func (client *testSubmissionClient) Submit(
	_ context.Context,
	endpoint string,
	input backend.SubmissionRequest,
) (backend.DeliveryResponse, error) {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.submitURL = endpoint
	client.submission = input
	return client.response, client.submitErr
}

// snapshot returns a thread-safe copy of captured authentication and submission inputs.
func (client *testSubmissionClient) snapshot() testSubmissionSnapshot {
	client.mu.Lock()
	defer client.mu.Unlock()
	return testSubmissionSnapshot{
		authEndpoint: client.authEndpoint,
		authProtocol: client.authProtocol,
		authEmail:    client.authEmail,
		authUsername: client.authUsername,
		authPassword: client.authPassword,
		submitURL:    client.submitURL,
		submission:   client.submission,
	}
}
