package imapserver

import (
	"context"
	"sync"

	"github.com/emersion/go-imap/v2"
)

// testService records authentication and mailbox callbacks for IMAP tests.
type testService struct {
	mu           sync.Mutex
	authEndpoint string
	authProtocol string
	authEmail    string
	authUsername string
	authPassword string
	authErr      error
	endpoint     string
	protocol     string
	email        string
	operation    string
	input        any
	executeErr   error
	pollErr      error
	appendErr    error
	searchNums   []uint32
	fetchResult  []imapMessage
	zeroUIDMeta  bool
	appendInputs []map[string]any
}

// Authenticate records credentials and returns the fixture's configured result.
func (service *testService) Authenticate(_ context.Context, endpoint, protocol, email, username, password string) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.authEndpoint = endpoint
	service.authProtocol = protocol
	service.authEmail = email
	service.authUsername = username
	service.authPassword = password
	return service.authErr
}

// Execute records a mailbox callback and fills fake protocol responses when requested.
func (service *testService) Execute(_ context.Context, endpoint, protocol, email, operation string, input, output any) error {
	service.mu.Lock()
	service.endpoint = endpoint
	service.protocol = protocol
	service.email = email
	service.operation = operation
	service.input = input
	if operation == "APPEND" {
		if mapped, ok := input.(map[string]any); ok {
			service.appendInputs = append(service.appendInputs, mapped)
		}
	}
	executeErr := service.executeErr
	pollErr := service.pollErr
	appendErr := service.appendErr
	searchNums := append([]uint32(nil), service.searchNums...)
	fetchMessages := append([]imapMessage(nil), service.fetchResult...)
	zeroUIDMeta := service.zeroUIDMeta
	service.mu.Unlock()
	if operation == "POLL" && pollErr != nil {
		return pollErr
	}
	if operation == "APPEND" && appendErr != nil {
		return appendErr
	}
	if executeErr != nil {
		return executeErr
	}
	switch result := output.(type) {
	case *statusData:
		if !zeroUIDMeta {
			messages := uint32(3)
			result.NumMessages = &messages
			result.UIDValidity = 12
		}
	case *listResponse:
		result.Mailboxes = []listMailbox{{
			Name:      "INBOX",
			Delimiter: "/",
			Status:    &statusData{},
		}}
	case *selectResponse:
		result.NumMessages = 1
		if !zeroUIDMeta {
			result.UIDValidity = 12
			result.UIDNext = 2
		}
		result.Flags = []imap.Flag{imap.FlagSeen}
	case *searchResponse:
		result.Numbers = searchNums
	case *fetchResponse:
		result.Messages = fetchMessages
	}
	return nil
}

// lastInput returns the most recent callback input map captured by Execute.
func (service *testService) lastInput() map[string]any {
	service.mu.Lock()
	defer service.mu.Unlock()
	mapped, _ := service.input.(map[string]any)
	return mapped
}

// snapshot returns a synchronized copy of the captured callback values.
func (service *testService) snapshot() serviceSnapshot {
	service.mu.Lock()
	defer service.mu.Unlock()
	return serviceSnapshot{
		authEndpoint: service.authEndpoint,
		authProtocol: service.authProtocol,
		authEmail:    service.authEmail,
		authUsername: service.authUsername,
		authPassword: service.authPassword,
		endpoint:     service.endpoint,
		protocol:     service.protocol,
		email:        service.email,
		operation:    service.operation,
	}
}
