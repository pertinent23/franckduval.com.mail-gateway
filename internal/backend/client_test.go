package backend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestAuthenticatePostsCredentialsAndRejectsBadCredentials verifies the auth callback envelope and rejection behavior.
func TestAuthenticatePostsCredentialsAndRejectsBadCredentials(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]json.RawMessage
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Errorf("decode auth payload: %v", err)
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		var operation string
		var data map[string]string
		if err := json.Unmarshal(payload["operation"], &operation); err != nil {
			t.Errorf("decode auth operation: %v", err)
		}
		if err := json.Unmarshal(payload["data"], &data); err != nil {
			t.Errorf("decode auth data: %v", err)
		}
		if len(payload) != 2 || operation != "AUTHENTICATE" || len(data) != 4 ||
			data["protocol"] != "imap" || data["email"] != "user@example.test" ||
			data["username"] != "user@example.test" || data["password"] != "secret" {
			t.Errorf("unexpected auth payload: %#v", payload)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"authenticated":false}`))
	}))
	defer server.Close()

	client := NewClient(0)
	err := client.Authenticate(context.Background(), server.URL, "imap", "user@example.test", "user@example.test", "secret")
	if !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Authenticate() error = %v, want %v", err, ErrUnauthorized)
	}
}

// TestAuthenticateSupportsSMTPProtocol verifies SMTP uses the shared auth callback contract.
func TestAuthenticateSupportsSMTPProtocol(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload struct {
			Operation string            `json:"operation"`
			Data      map[string]string `json:"data"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload.Operation != "AUTHENTICATE" ||
			payload.Data["protocol"] != "smtp" ||
			payload.Data["email"] != "alice@example.test" ||
			payload.Data["username"] != "alice@example.test" ||
			payload.Data["password"] != "secret" {
			t.Errorf("unexpected SMTP authentication callback: %#v", payload)
		}
		_, _ = writer.Write([]byte(`{"authenticated":true}`))
	}))
	defer server.Close()

	if err := NewClient(0).Authenticate(
		context.Background(),
		server.URL,
		"smtp",
		"alice@example.test",
		"alice@example.test",
		"secret",
	); err != nil {
		t.Fatal(err)
	}
}

// TestClientDoesNotFollowRedirects prevents leaking callbacks or credentials across HTTP redirects.
func TestClientDoesNotFollowRedirects(t *testing.T) {
	redirected := false
	target := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		redirected = true
		_, _ = writer.Write([]byte(`{"authenticated":true}`))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	err := NewClient(0).Authenticate(context.Background(), redirector.URL, "imap", "user@example.test", "user@example.test", "secret")
	var serviceErr *ServiceError
	if err == nil || redirected || !errors.As(err, &serviceErr) || serviceErr.StatusCode != http.StatusFound {
		t.Fatalf("Authenticate() redirect result: err=%v redirected=%v", err, redirected)
	}
}

// TestExecuteReturnsOperationErrorOnSubscriberRejection verifies typed application errors.
func TestExecuteReturnsOperationErrorOnSubscriberRejection(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"ok":false,"error":"no such mailbox"}`))
	}))
	defer server.Close()

	err := NewClient(0).Execute(context.Background(), server.URL, "imap", "user@example.test", "SELECT", nil, nil)
	var opErr *OperationError
	if !errors.As(err, &opErr) || opErr.Message != "no such mailbox" {
		t.Fatalf("Execute() error = %#v, want OperationError(no such mailbox)", err)
	}
}

// TestExecuteDecodesEnvelopeData checks mailbox request fields and response decoding.
func TestExecuteDecodesEnvelopeData(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]json.RawMessage
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		var operation string
		var data map[string]any
		if err := json.Unmarshal(payload["operation"], &operation); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(payload["data"], &data); err != nil {
			t.Fatal(err)
		}
		if len(payload) != 2 || operation != "STATUS" || len(data) != 3 ||
			data["protocol"] != "imap" || data["email"] != "user@example.test" ||
			data["mailbox"] != "INBOX" {
			t.Errorf("unexpected operation payload: %#v", payload)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"ok":true,"data":{"messages":7}}`))
	}))
	defer server.Close()

	var result map[string]int
	err := NewClient(0).Execute(context.Background(), server.URL, "imap", "user@example.test", "STATUS", map[string]string{
		"mailbox": "INBOX",
	}, &result)
	if err != nil {
		t.Fatal(err)
	}
	if result["messages"] != 7 {
		t.Fatalf("messages = %d, want 7", result["messages"])
	}
}

// TestExecuteRejectsMissingSuccessField rejects ambiguous subscriber responses.
func TestExecuteRejectsMissingSuccessField(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"data":{"messages":7}}`))
	}))
	defer server.Close()

	err := NewClient(0).Execute(context.Background(), server.URL, "imap", "user@example.test", "STATUS", nil, nil)
	if err == nil {
		t.Fatal("Execute() accepted a response missing the ok field")
	}
}

// TestExecuteRejectsMissingDataForResult requires result data when the caller expects it.
func TestExecuteRejectsMissingDataForResult(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()

	var result map[string]int
	err := NewClient(0).Execute(context.Background(), server.URL, "pop3", "user@example.test", "STAT", nil, &result)
	if err == nil {
		t.Fatal("Execute() accepted a response missing required data")
	}
}

// TestAuthenticateRejectsMalformedSuccessResponse rejects incomplete auth responses.
func TestAuthenticateRejectsMalformedSuccessResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{}`))
	}))
	defer server.Close()

	err := NewClient(0).Authenticate(context.Background(), server.URL, "imap", "user@example.test", "user@example.test", "secret")
	if err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("Authenticate() error = %v, want malformed-response error", err)
	}
}

// TestDeliverRequiresExplicitDecision rejects a delivery response without acceptance.
func TestDeliverRequiresExplicitDecision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{}`))
	}))
	defer server.Close()

	_, err := NewClient(0).Deliver(context.Background(), server.URL, DeliveryRequest{Protocol: "smtp"})
	if err == nil {
		t.Fatal("Deliver() accepted a response missing the accepted field")
	}
}

// TestDeliverUsesOperationDataEnvelope verifies the exact top-level callback shape.
func TestDeliverUsesOperationDataEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]json.RawMessage
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if len(payload) != 2 || string(payload["operation"]) != `"DELIVER"` {
			t.Errorf("unexpected top-level delivery envelope: %#v", payload)
		}
		var data DeliveryRequest
		if err := json.Unmarshal(payload["data"], &data); err != nil {
			t.Fatal(err)
		}
		if data.Protocol != "smtp" || data.Recipient != "user@example.test" {
			t.Errorf("unexpected delivery data: %#v", data)
		}
		_, _ = writer.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()

	_, err := NewClient(0).Deliver(context.Background(), server.URL, DeliveryRequest{
		Protocol: "smtp", Recipient: "user@example.test",
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSubmitUsesSendEnvelope verifies outbound SMTP submissions use the selected callback.
func TestSubmitUsesSendEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload struct {
			Operation string            `json:"operation"`
			Data      SubmissionRequest `json:"data"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload.Operation != "SEND" || payload.Data.Protocol != "smtp" ||
			payload.Data.Email != "alice@example.test" ||
			payload.Data.Sender != "alice@example.test" ||
			len(payload.Data.Recipients) != 1 || payload.Data.Recipients[0] != "bob@example.net" ||
			string(payload.Data.Raw) != "Subject: test\r\n\r\nbody\r\n" {
			t.Errorf("unexpected submission callback: %#v", payload)
		}
		_, _ = writer.Write([]byte(`{"accepted":true}`))
	}))
	defer server.Close()

	_, err := NewClient(0).Submit(context.Background(), server.URL, SubmissionRequest{
		Protocol:   "smtp",
		Email:      "alice@example.test",
		Sender:     "alice@example.test",
		Recipients: []string{"bob@example.net"},
		Raw:        []byte("Subject: test\r\n\r\nbody\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestSubmitRequiresExplicitDecision rejects ambiguous outbound callback responses.
func TestSubmitRequiresExplicitDecision(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`{}`))
	}))
	defer server.Close()

	_, err := NewClient(0).Submit(context.Background(), server.URL, SubmissionRequest{})
	if err == nil {
		t.Fatal("Submit() accepted a response missing the accepted field")
	}
}
