package pop3

import (
	"context"
	"errors"
	"sync"
)

// testService records subscriber calls and returns deterministic mailbox fixtures.
type testService struct {
	mu         sync.Mutex
	authArgs   []string
	operations []string
	lastInput  any
	failAuth   bool
	failQuit   bool
	statSize   int64
}

// Authenticate records the call and optionally returns a controlled rejection.
func (service *testService) Authenticate(_ context.Context, endpoint, protocol, email, username, password string) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.authArgs = []string{endpoint, protocol, email, username, password}
	if service.failAuth {
		return errors.New("authentication error")
	}
	return nil
}

// Execute records operations and supplies fixture POP3 mailbox results.
func (service *testService) Execute(_ context.Context, endpoint, protocol, email, operation string, input, output any) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	service.operations = append(service.operations, operation)
	service.lastInput = input
	if operation == "QUIT" && service.failQuit {
		return errors.New("quit commit failed")
	}
	switch result := output.(type) {
	case *StatResponse:
		size := int64(30)
		if service.statSize != 0 {
			size = service.statSize
		}
		result.Count, result.Size = 2, size
	case *MessagesResponse:
		messages := []MessageSummary{
			{ID: 1, UID: "uid-1", Size: 10},
			{ID: 2, UID: "uid-2", Size: 20},
		}
		if selected, ok := input.(MessageIDInput); ok {
			for _, message := range messages {
				if message.ID == selected.ID {
					result.Messages = []MessageSummary{message}
				}
			}
		} else {
			result.Messages = messages
		}
	case *MessageResponse:
		var selected int
		switch typed := input.(type) {
		case MessageIDInput:
			selected = typed.ID
		case TopInput:
			selected = typed.ID
		}
		if selected == 1 || selected == 2 {
			result.Message = Message{ID: selected, UID: "uid", Size: 15, Raw: []byte(".hello\r\nbody\r\n")}
		}
	}
	if endpoint != "https://mailbox.test" || protocol != Protocol || email != "user@example.test" {
		return errors.New("unexpected mailbox route")
	}
	return nil
}
