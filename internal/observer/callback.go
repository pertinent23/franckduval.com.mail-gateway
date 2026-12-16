package observer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type callbackEnvelope struct {
	Operation string `json:"operation"`
	Data      any    `json:"data"`
}

type callbackClient struct {
	http *http.Client
}

func newCallbackClient(timeout time.Duration) *callbackClient {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxIdleConns = 64
	transport.MaxIdleConnsPerHost = 16
	transport.IdleConnTimeout = 90 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second
	return &callbackClient{
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (client *callbackClient) post(ctx context.Context, endpoint, operation string, data any) error {
	body, err := json.Marshal(callbackEnvelope{Operation: operation, Data: data})
	if err != nil {
		return fmt.Errorf("encode observer callback: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create observer callback request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")

	response, err := client.http.Do(request)
	if err != nil {
		return fmt.Errorf("call observer callback: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return nil
	}
	responseBody, err := io.ReadAll(io.LimitReader(response.Body, 4097))
	if err != nil {
		return fmt.Errorf("read observer callback response: %w", err)
	}
	message := strings.TrimSpace(string(responseBody))
	if len(message) > 512 {
		message = message[:512]
	}
	return fmt.Errorf("observer callback returned HTTP %d: %s", response.StatusCode, message)
}

func (client *callbackClient) postWithRetry(ctx context.Context, endpoint, operation string, data any) error {
	delay := 250 * time.Millisecond
	var lastErr error
	for attempt := 0; attempt < 4; attempt++ {
		if err := client.post(ctx, endpoint, operation, data); err == nil {
			return nil
		} else {
			lastErr = err
		}
		if attempt == 3 {
			break
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay *= 2
	}
	return lastErr
}
