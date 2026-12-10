package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// TestSubscriptionAPIIsUnauthenticatedAndPersists verifies subscription routes and persistence.
func TestSubscriptionAPIIsUnauthenticatedAndPersists(t *testing.T) {
	registryPath := filepath.Join(t.TempDir(), "subscriptions.json")
	subscriptions, err := registry.Load(registryPath)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewRouter(subscriptions, &testSender{})
	if err != nil {
		t.Fatal(err)
	}

	body := []byte(`{
		"id":"billing",
		"pattern":"^billing@example\\.test$",
		"inbound_url":"https://billing.test/inbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`)
	created := httptest.NewRecorder()
	handler.ServeHTTP(created, httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewReader(body)))
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", created.Code, created.Body.String())
	}

	loaded, err := registry.Load(registryPath)
	if err != nil {
		t.Fatal(err)
	}
	match, err := loaded.Match("billing@example.test")
	if err != nil || match.ID != "billing" {
		t.Fatalf("persisted subscription match = %#v, error = %v", match, err)
	}

	listed := httptest.NewRecorder()
	handler.ServeHTTP(listed, httptest.NewRequest(http.MethodGet, "/v1/subscriptions", nil))
	var values []registry.Subscription
	if err := json.Unmarshal(listed.Body.Bytes(), &values); err != nil {
		t.Fatal(err)
	}
	if listed.Code != http.StatusOK || len(values) != 1 || values[0].ID != "billing" {
		t.Fatalf("list response status=%d subscriptions=%#v", listed.Code, values)
	}
}

// TestSubscriptionAPIRejectsNonHTTPURLs rejects unsupported callback schemes.
func TestSubscriptionAPIRejectsNonHTTPURLs(t *testing.T) {
	handler, err := NewRouter(registry.NewRegistry(), &testSender{})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewBufferString(`{
		"id":"bad",
		"pattern":".*",
		"inbound_url":"file:///tmp/message",
		"auth_url":"https://service.test/auth",
		"mailbox_url":"https://service.test/mailbox"
	}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusBadRequest, response.Body.String())
	}
}

// TestSendReturnsOnlySuccessResult checks the outgoing API's success response shape.
func TestSendReturnsOnlySuccessResult(t *testing.T) {
	sender := &testSender{}
	handler, err := NewRouter(registry.NewRegistry(), sender)
	if err != nil {
		t.Fatal(err)
	}
	body := `{
		"method":"smtp",
		"config":{"smtp":{"host":"smtp.example.test","port":587,"username":"user","password":"secret"}},
		"data":{"from":"sender@example.test","to":"recipient@example.test","subject":"Hello","text":"Message"}
	}`

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/send", bytes.NewBufferString(body)))
	var result map[string]bool
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusOK || len(result) != 1 || !result["success"] {
		t.Fatalf("send response status=%d body=%s", response.Code, response.Body.String())
	}
	if sender.request.Method != "smtp" || sender.request.Data.To != "recipient@example.test" {
		t.Fatalf("sender received request %#v", sender.request)
	}
}

// TestSendReturnsFalseOnDeliveryError checks failures return a single false flag.
func TestSendReturnsFalseOnDeliveryError(t *testing.T) {
	handler, err := NewRouter(registry.NewRegistry(), &testSender{err: errors.New("delivery failed")})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"method":"smtp","config":{},"data":{}}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/send", bytes.NewBufferString(body)))
	var result map[string]bool
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadGateway || len(result) != 1 || result["success"] {
		t.Fatalf("send response status=%d body=%s", response.Code, response.Body.String())
	}
}

// TestSendInvalidJSONReturnsOnlyFailureFlag checks malformed bodies preserve the response contract.
func TestSendInvalidJSONReturnsOnlyFailureFlag(t *testing.T) {
	handler, err := NewRouter(registry.NewRegistry(), &testSender{})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/send", bytes.NewBufferString(`{"method":`)))
	var result map[string]bool
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadRequest || len(result) != 1 || result["success"] {
		t.Fatalf("send response status=%d body=%s", response.Code, response.Body.String())
	}
}
