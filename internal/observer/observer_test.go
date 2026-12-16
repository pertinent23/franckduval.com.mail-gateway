package observer

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRegistryEncryptsAndReloadsCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "observers.json")
	key := []byte("0123456789abcdef0123456789abcdef")
	registry, err := NewRegistry(path, key)
	if err != nil {
		t.Fatal(err)
	}
	current := testObserver()
	if err := registry.Register(current); err != nil {
		t.Fatal(err)
	}
	duplicate := current
	duplicate.ID = "another-observer"
	duplicate.Email = "ALICE@example.com"
	if err := registry.Register(duplicate); !errors.Is(err, ErrExists) {
		t.Fatalf("registering a duplicate email returned %v, want ErrExists", err)
	}
	want := Credentials{Username: current.Email, Password: "secret-password"}
	if err := registry.UpdateCredentials(current.ID, want); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), want.Password) {
		t.Fatal("observer file contains the plaintext password")
	}

	reloaded, err := NewRegistry(path, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reloaded.Credentials(current.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("reloaded credentials = %#v, want %#v", got, want)
	}
}

func TestManagerSubmitsFoldersAndPostsResult(t *testing.T) {
	mailboxCallbacks := make(chan callbackEnvelope, 2)
	serviceCallbacks := make(chan callbackEnvelope, 2)
	newCallbackServer := func(callbacks chan<- callbackEnvelope) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			defer request.Body.Close()
			var envelope callbackEnvelope
			if err := json.NewDecoder(request.Body).Decode(&envelope); err != nil {
				http.Error(writer, "invalid callback", http.StatusBadRequest)
				return
			}
			callbacks <- envelope
			writer.WriteHeader(http.StatusOK)
		}))
	}
	serviceServer := newCallbackServer(serviceCallbacks)
	defer serviceServer.Close()
	mailboxServer := newCallbackServer(mailboxCallbacks)
	defer mailboxServer.Close()

	current := testObserver()
	current.ServiceURL = serviceServer.URL
	current.MailboxURL = mailboxServer.URL
	registry, err := NewRegistry("", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(current); err != nil {
		t.Fatal(err)
	}
	if err := registry.UpdateCredentials(current.ID, Credentials{
		Username: current.Email,
		Password: "secret-password",
	}); err != nil {
		t.Fatal(err)
	}
	if err := registry.SetState(current.ID, StateActive, ""); err != nil {
		t.Fatal(err)
	}

	manager, err := NewManager(registry, testConnector{}, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	manager.Start(ctx)
	defer func() {
		cancel()
		manager.Close()
	}()

	if err := manager.Submit(current.ID, OperationRequest{
		RequestID: "request-1",
		Operation: "folders",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case envelope := <-mailboxCallbacks:
		if envelope.Operation != "REQUEST_RESULT" {
			t.Fatalf("callback operation = %q, want REQUEST_RESULT", envelope.Operation)
		}
		data, ok := envelope.Data.(map[string]any)
		if !ok {
			t.Fatalf("callback data has type %T", envelope.Data)
		}
		if data["request_id"] != "request-1" || data["success"] != true {
			t.Fatalf("unexpected callback data: %#v", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for operation callback")
	}
	select {
	case envelope := <-serviceCallbacks:
		t.Fatalf("operation result was incorrectly sent to service_url: %#v", envelope)
	default:
	}
}

func TestPOP3SummaryFallsBackWhenTOPIsUnsupported(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	session := newPOP3Session(context.Background(), client)
	defer session.abort()

	go func() {
		reader := bufio.NewReader(server)
		_, _ = reader.ReadString('\n')
		_, _ = fmt.Fprint(server, "-ERR TOP not supported\r\n")
	}()
	summary, err := session.summary(pop3Message{Number: 1, UIDL: "uid-1", Size: 42})
	if err != nil {
		t.Fatal(err)
	}
	if summary.Mailbox != "INBOX" || summary.Size != 42 || summary.ID == "" {
		t.Fatalf("unexpected fallback summary: %#v", summary)
	}
	if summary.Subject != "" || len(summary.From) != 0 {
		t.Fatalf("fallback unexpectedly contains headers: %#v", summary)
	}
}

func TestCallbackAcceptsSuccessfulResponseRegardlessOfBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(writer, strings.Repeat("x", 5000))
	}))
	defer server.Close()

	client := newCallbackClient(time.Second)
	if err := client.post(context.Background(), server.URL, "MESSAGE_CREATED", map[string]string{
		"event_id": "event-1",
	}); err != nil {
		t.Fatalf("successful callback with a response body failed: %v", err)
	}
}

func testObserver() Observer {
	return Observer{
		ID:       "external-mailbox",
		Email:    "alice@example.com",
		Protocol: ProtocolIMAP,
		Mailbox: Endpoint{
			Host: "imap.example.com", Port: 993, Security: SecurityImplicitTLS,
		},
		SMTP: Endpoint{
			Host: "smtp.example.com", Port: 465, Security: SecurityImplicitTLS,
		},
		ServiceURL: "https://service.example.com/observer",
		MailboxURL: "https://service.example.com/mailbox",
	}
}

type testConnector struct{}

func (testConnector) Test(context.Context, Observer, Credentials) error { return nil }
func (testConnector) Count(context.Context, Observer, Credentials, string) (int, error) {
	return 0, nil
}
func (testConnector) Folders(context.Context, Observer, Credentials) ([]string, error) {
	return []string{"INBOX", "Archive"}, nil
}
func (testConnector) List(context.Context, Observer, Credentials, OperationRequest) (OperationResult, error) {
	return OperationResult{}, nil
}
func (testConnector) Fetch(context.Context, Observer, Credentials, string, string) ([]byte, error) {
	return nil, nil
}
func (testConnector) Watch(
	ctx context.Context,
	_ Observer,
	_ Credentials,
	_ func(MailboxEvent) error,
	_ func(string, FolderCursor) error,
	_ func(string) error,
) error {
	<-ctx.Done()
	return ctx.Err()
}
