package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/delivery"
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
		"outbound_url":"https://billing.test/outbound",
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
	if err != nil || match.ID != "billing" || match.OutboundURL != "https://billing.test/outbound" {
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

// TestUpdateSubscriptionAddsOutboundURL verifies PUT replaces an existing subscription.
func TestUpdateSubscriptionAddsOutboundURL(t *testing.T) {
	subscriptions := registry.NewRegistry()
	handler, err := NewRouter(subscriptions, &testSender{})
	if err != nil {
		t.Fatal(err)
	}

	created := httptest.NewRecorder()
	handler.ServeHTTP(created, httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewBufferString(`{
		"id":"billing",
		"pattern":"^billing@example\\.test$",
		"inbound_url":"https://billing.test/inbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`)))
	if created.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", created.Code, created.Body.String())
	}

	updated := httptest.NewRecorder()
	handler.ServeHTTP(updated, httptest.NewRequest(http.MethodPut, "/v1/subscriptions/billing", bytes.NewBufferString(`{
		"pattern":"^billing@example\\.test$",
		"inbound_url":"https://billing.test/inbound",
		"outbound_url":"https://billing.test/outbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`)))
	if updated.Code != http.StatusOK {
		t.Fatalf("update status = %d, body = %s", updated.Code, updated.Body.String())
	}

	match, err := subscriptions.Match("billing@example.test")
	if err != nil || match.OutboundURL != "https://billing.test/outbound" {
		t.Fatalf("updated subscription = (%#v, %v)", match, err)
	}
}

// TestUpdateSubscriptionValidatesIDAndExistence checks path identity and missing resources.
func TestUpdateSubscriptionValidatesIDAndExistence(t *testing.T) {
	handler, err := NewRouter(registry.NewRegistry(), &testSender{})
	if err != nil {
		t.Fatal(err)
	}
	body := `{
		"id":"billing",
		"pattern":"^billing@example\\.test$",
		"inbound_url":"https://billing.test/inbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`

	notFound := httptest.NewRecorder()
	handler.ServeHTTP(notFound, httptest.NewRequest(http.MethodPut, "/v1/subscriptions/billing", bytes.NewBufferString(body)))
	if notFound.Code != http.StatusNotFound {
		t.Fatalf("missing subscription status = %d, want %d", notFound.Code, http.StatusNotFound)
	}

	mismatch := httptest.NewRecorder()
	handler.ServeHTTP(mismatch, httptest.NewRequest(http.MethodPut, "/v1/subscriptions/other", bytes.NewBufferString(body)))
	if mismatch.Code != http.StatusBadRequest {
		t.Fatalf("mismatched subscription status = %d, want %d", mismatch.Code, http.StatusBadRequest)
	}
}

// TestSubscriptionAPIRejectsNonHTTPOutboundURL validates the optional send callback.
func TestSubscriptionAPIRejectsNonHTTPOutboundURL(t *testing.T) {
	handler, err := NewRouter(registry.NewRegistry(), &testSender{})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewBufferString(`{
		"id":"bad",
		"pattern":".*",
		"inbound_url":"https://service.test/inbound",
		"outbound_url":"file:///tmp/message",
		"auth_url":"https://service.test/auth",
		"mailbox_url":"https://service.test/mailbox"
	}`))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusBadRequest, response.Body.String())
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
	if sender.request.Method != "smtp" || len(sender.request.Data.To) != 1 || sender.request.Data.To[0] != "recipient@example.test" {
		t.Fatalf("sender received request %#v", sender.request)
	}
}

// TestSendSupportsCcBccReplyToThreadingAndCustomHeaders checks full email field decoding.
func TestSendSupportsCcBccReplyToThreadingAndCustomHeaders(t *testing.T) {
	sender := &testSender{}
	handler, err := NewRouter(registry.NewRegistry(), sender)
	if err != nil {
		t.Fatal(err)
	}
	body := `{
		"method":"http",
		"config":{"http":{"tenancy_ocid":"t","user_ocid":"u","region":"eu-frankfurt-1","fingerprint":"f","private_key":"k","compartment_ocid":"c"}},
		"data":{
			"from":"Franck <sender@example.test>",
			"to":["Alice <alice@example.test>","bob@example.test"],
			"cc":"cc@example.test",
			"bcc":["bcc1@example.test","bcc2@example.test"],
			"reply_to":"reply@example.test",
			"subject":"Full email",
			"text":"Hello",
			"date":"2026-12-13T22:00:00Z",
			"message_id":"<msg-1@example.test>",
			"in_reply_to":"<parent@example.test>",
			"references":["<root@example.test>","<parent@example.test>"],
			"headers":{"X-Custom":"value"}
		}
	}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/send", bytes.NewBufferString(body)))
	if response.Code != http.StatusOK {
		t.Fatalf("send status = %d body = %s", response.Code, response.Body.String())
	}
	data := sender.request.Data
	if len(data.To) != 2 || len(data.Cc) != 1 || len(data.Bcc) != 2 ||
		len(data.ReplyTo) != 1 || data.Headers["X-Custom"] != "value" ||
		len(data.References) != 2 || len(data.InReplyTo) != 1 {
		t.Fatalf("decoded full message = %#v", data)
	}
}

// TestSendForwardsMultipleAttachments verifies base64 attachment decoding on POST /v1/send.
func TestSendForwardsMultipleAttachments(t *testing.T) {
	sender := &testSender{}
	handler, err := NewRouter(registry.NewRegistry(), sender)
	if err != nil {
		t.Fatal(err)
	}
	body := `{
		"method":"http",
		"config":{"http":{"tenancy_ocid":"t","user_ocid":"u","region":"eu-frankfurt-1","fingerprint":"f","private_key":"k","compartment_ocid":"c"}},
		"data":{
			"from":"sender@example.test",
			"to":"recipient@example.test",
			"subject":"Attachments",
			"text":"See attached",
			"attachments":[
				{"filename":"one.pdf","content_type":"application/pdf","content":"cGRmLWRhdGE="},
				{"filename":"two.txt","content":"dGV4dC1kYXRh"}
			]
		}
	}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/send", bytes.NewBufferString(body)))
	if response.Code != http.StatusOK {
		t.Fatalf("send status = %d body = %s", response.Code, response.Body.String())
	}
	if len(sender.request.Data.Attachments) != 2 ||
		sender.request.Data.Attachments[0].Filename != "one.pdf" ||
		string(sender.request.Data.Attachments[0].Content) != "pdf-data" ||
		sender.request.Data.Attachments[1].Filename != "two.txt" ||
		string(sender.request.Data.Attachments[1].Content) != "text-data" {
		t.Fatalf("decoded attachments = %#v", sender.request.Data.Attachments)
	}
}

// TestSendReturnsBadRequestOnValidationFailure verifies 400 status for invalid message or config.
func TestSendReturnsBadRequestOnValidationFailure(t *testing.T) {
	handler, err := NewRouter(registry.NewRegistry(), delivery.Service{})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"method":"smtp","config":{},"data":{"from":"bad","to":"alice@example.test","subject":"Hi","text":"Body"}}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/send", bytes.NewBufferString(body)))
	var result map[string]bool
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusBadRequest || len(result) != 1 || result["success"] {
		t.Fatalf("send validation status=%d body=%s, want 400 {\"success\":false}", response.Code, response.Body.String())
	}
}

// TestSendReturnsFalseOnDeliveryError checks transport failures return 502 with a single false flag.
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

// TestSubscriptionProvisionsCertificateAndPrunesOnRemoval checks Auto-TLS lifecycle hooks.
func TestSubscriptionProvisionsCertificateAndPrunesOnRemoval(t *testing.T) {
	subscriptions := registry.NewRegistry()
	provisioner := &testTLSProvisioner{}
	handler, err := NewRouterWithTLSProvisioner(subscriptions, &testSender{}, provisioner)
	if err != nil {
		t.Fatal(err)
	}

	body := `{
		"id":"billing",
		"pattern":"^[^@]+@example\\.com$",
		"inbound_url":"https://billing.test/inbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewBufferString(body)))
	if response.Code != http.StatusCreated {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusCreated, response.Body.String())
	}
	if provisioner.domain != "example.com" || provisioner.calls != 1 {
		t.Fatalf("provisioned domain = %q calls = %d", provisioner.domain, provisioner.calls)
	}

	// Duplicate ID must be rejected with 409 BEFORE calling EnsureCertificate again.
	duplicate := httptest.NewRecorder()
	handler.ServeHTTP(duplicate, httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewBufferString(body)))
	if duplicate.Code != http.StatusConflict || provisioner.calls != 1 {
		t.Fatalf("duplicate status = %d calls = %d, want 409 without extra TLS provisioning", duplicate.Code, provisioner.calls)
	}

	updated := httptest.NewRecorder()
	handler.ServeHTTP(updated, httptest.NewRequest(http.MethodPut, "/v1/subscriptions/billing", bytes.NewBufferString(`{
		"id":"billing",
		"pattern":"^[^@]+@new-example\\.com$",
		"inbound_url":"https://billing.test/inbound",
		"outbound_url":"https://billing.test/outbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`)))
	if updated.Code != http.StatusOK || provisioner.domain != "new-example.com" || provisioner.calls != 2 {
		t.Fatalf("update status = %d domain = %q calls = %d", updated.Code, provisioner.domain, provisioner.calls)
	}
	if !reflect.DeepEqual(provisioner.retained, []string{"new-example.com"}) {
		t.Fatalf("retained domains after update = %#v", provisioner.retained)
	}

	removed := httptest.NewRecorder()
	handler.ServeHTTP(removed, httptest.NewRequest(http.MethodDelete, "/v1/subscriptions/billing", nil))
	if removed.Code != http.StatusNoContent || !reflect.DeepEqual(provisioner.retained, []string{}) {
		t.Fatalf("remove status = %d retained = %#v", removed.Code, provisioner.retained)
	}
}

// TestSubscriptionIsNotStoredWhenCertificateProvisioningFails verifies atomic failure before persistence.
func TestSubscriptionIsNotStoredWhenCertificateProvisioningFails(t *testing.T) {
	subscriptions := registry.NewRegistry()
	provisioner := &testTLSProvisioner{err: errors.New("ACME unavailable")}
	handler, err := NewRouterWithTLSProvisioner(subscriptions, &testSender{}, provisioner)
	if err != nil {
		t.Fatal(err)
	}

	body := `{
		"id":"billing",
		"pattern":"^[^@]+@example\\.com$",
		"inbound_url":"https://billing.test/inbound",
		"auth_url":"https://billing.test/auth",
		"mailbox_url":"https://billing.test/mailbox"
	}`
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "/v1/subscriptions", bytes.NewBufferString(body)))
	if response.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d; body=%s", response.Code, http.StatusBadGateway, response.Body.String())
	}
	if len(subscriptions.List()) != 0 {
		t.Fatalf("subscription count = %d, want 0", len(subscriptions.List()))
	}
}
