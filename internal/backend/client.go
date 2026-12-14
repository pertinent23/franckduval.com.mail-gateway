package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrUnauthorized means the subscriber explicitly rejected authentication credentials.
var ErrUnauthorized = errors.New("credentials rejected")

// ErrMissingData means the subscriber returned ok=true without a data object.
var ErrMissingData = errors.New("subscriber response is missing data")

// Client calls subscriber authentication, mailbox, and mail-delivery APIs.
type Client struct {
	http *http.Client
}

// NewClient creates a subscriber client with a pooled transport, redirect blocking,
// and a request timeout defaulting to 15 seconds.
func NewClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	var transport *http.Transport
	if baseTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = baseTransport.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.MaxIdleConns = 256
	transport.MaxIdleConnsPerHost = 64
	transport.IdleConnTimeout = 90 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second

	return &Client{
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Authenticate posts credentials to the subscriber and requires explicit acceptance.
func (client *Client) Authenticate(ctx context.Context, endpoint, protocol, email, username, password string) error {
	var response authenticationResponse
	err := client.post(ctx, endpoint, "AUTHENTICATE", map[string]string{
		"protocol": protocol,
		"email":    email,
		"username": username,
		"password": password,
	}, &response)
	if errors.Is(err, ErrUnauthorized) {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	if response.Authenticated == nil {
		return errors.New("subscriber authentication response is missing authenticated")
	}
	if !*response.Authenticated {
		return ErrUnauthorized
	}
	return nil
}

// Execute sends one mailbox operation using the operation/data callback envelope.
func (client *Client) Execute(ctx context.Context, endpoint, protocol, email, operation string, input, output any) error {
	var response operationResponse
	data, err := operationData(protocol, email, input)
	if err != nil {
		return fmt.Errorf("encode subscriber operation data: %w", err)
	}
	err = client.post(ctx, endpoint, operation, data, &response)
	if err != nil {
		return err
	}
	if response.OK == nil {
		return errors.New("subscriber response is missing the ok field")
	}
	if !*response.OK {
		message := strings.TrimSpace(response.Error)
		if message == "" {
			message = "subscriber service rejected the operation"
		}
		return &OperationError{Message: message}
	}
	if output == nil {
		return nil
	}
	if len(response.Data) == 0 || string(response.Data) == "null" {
		return ErrMissingData
	}
	if err := json.Unmarshal(response.Data, output); err != nil {
		return fmt.Errorf("decode subscriber response: %w", err)
	}
	return nil
}

// Deliver sends an inbound SMTP message and decodes the subscriber's decision.
func (client *Client) Deliver(ctx context.Context, endpoint string, input DeliveryRequest) (DeliveryResponse, error) {
	var response deliveryDecision
	err := client.post(ctx, endpoint, "DELIVER", input, &response)
	if err != nil {
		return DeliveryResponse{}, err
	}
	if response.Accepted == nil {
		return DeliveryResponse{}, errors.New("subscriber delivery response is missing accepted")
	}
	return DeliveryResponse{Accepted: *response.Accepted, Message: response.Message}, nil
}

// Submit sends one authenticated SMTP message to the subscriber's outbound endpoint.
func (client *Client) Submit(ctx context.Context, endpoint string, input SubmissionRequest) (DeliveryResponse, error) {
	var response deliveryDecision
	err := client.post(ctx, endpoint, "SEND", input, &response)
	if err != nil {
		return DeliveryResponse{}, err
	}
	if response.Accepted == nil {
		return DeliveryResponse{}, errors.New("subscriber submission response is missing accepted")
	}
	return DeliveryResponse{Accepted: *response.Accepted, Message: response.Message}, nil
}

// post sends one JSON callback and decodes its successful response.
func (client *Client) post(ctx context.Context, endpoint, operation string, data, output any) error {
	parsed, err := url.ParseRequestURI(endpoint)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("invalid subscriber URL %q", endpoint)
	}

	body, err := json.Marshal(callbackEnvelope{Operation: operation, Data: data})
	if err != nil {
		return fmt.Errorf("encode subscriber request: %w", err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create subscriber request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")

	response, err := client.http.Do(request)
	if err != nil {
		return fmt.Errorf("call subscriber service: %w", err)
	}
	defer response.Body.Close()

	const maxResponseBytes = 64 << 20
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read subscriber response: %w", err)
	}
	if len(responseBody) > maxResponseBytes {
		return errors.New("subscriber response exceeds 64 MiB")
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return ErrUnauthorized
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		message := strings.TrimSpace(string(responseBody))
		if len(message) > 512 {
			message = message[:512]
		}
		return &ServiceError{StatusCode: response.StatusCode, Message: message}
	}
	if output != nil && len(responseBody) > 0 {
		if err := json.Unmarshal(responseBody, output); err != nil {
			return fmt.Errorf("decode subscriber response: %w", err)
		}
	}
	return nil
}

// operationData adds the protocol and mailbox identity to operation-specific fields.
func operationData(protocol, email string, input any) (map[string]json.RawMessage, error) {
	data := make(map[string]json.RawMessage)
	if input != nil {
		encoded, err := json.Marshal(input)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(encoded, &data); err != nil {
			return nil, fmt.Errorf("operation data must be a JSON object: %w", err)
		}
	}
	protocolJSON, _ := json.Marshal(protocol)
	emailJSON, _ := json.Marshal(email)
	data["protocol"] = protocolJSON
	data["email"] = emailJSON
	return data, nil
}
