package delivery

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/emaildataplane"
)

// ociHTTPClient pools TLS connections across outbound OCI Email Delivery submissions.
var ociHTTPClient = newOCIHTTPClient()

// newOCIHTTPClient constructs a shared HTTP client so per-request OCI clients do not leak transports.
func newOCIHTTPClient() *http.Client {
	var transport *http.Transport
	if baseTransport, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = baseTransport.Clone()
	} else {
		transport = &http.Transport{}
	}
	transport.MaxIdleConns = 128
	transport.MaxIdleConnsPerHost = 32
	transport.IdleConnTimeout = 90 * time.Second
	transport.TLSHandshakeTimeout = 10 * time.Second

	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sendOCI submits a single-recipient message through OCI's signed Email Delivery API.
func sendOCI(ctx context.Context, config OCIConfig, message Message) error {
	var passphrase *string
	if config.PrivateKeyPassphrase != "" {
		passphrase = common.String(config.PrivateKeyPassphrase)
	}
	provider := common.NewRawConfigurationProvider(
		config.TenancyOCID,
		config.UserOCID,
		config.Region,
		config.Fingerprint,
		config.PrivateKey,
		passphrase,
	)
	if ok, err := common.IsConfigurationProviderValid(provider); !ok {
		return validationError(fmt.Errorf("invalid OCI credentials: %w", err))
	}
	client, err := emaildataplane.NewEmailDPClientWithConfigurationProvider(provider)
	if err != nil {
		return validationError(fmt.Errorf("create OCI Email Delivery client: %w", err))
	}
	client.HTTPClient = ociHTTPClient

	retryPolicy := common.NoRetryPolicy()
	_, err = client.SubmitEmail(ctx, emaildataplane.SubmitEmailRequest{
		SubmitEmailDetails: emaildataplane.SubmitEmailDetails{
			Sender: &emaildataplane.Sender{
				SenderAddress: &emaildataplane.EmailAddress{Email: common.String(message.From)},
				CompartmentId: common.String(config.CompartmentOCID),
			},
			Recipients: &emaildataplane.Recipients{
				To: []emaildataplane.EmailAddress{{Email: common.String(message.To)}},
			},
			Subject:  common.String(message.Subject),
			BodyText: optionalString(message.Text),
			BodyHtml: optionalString(message.HTML),
		},
		RequestMetadata: common.RequestMetadata{RetryPolicy: &retryPolicy},
	})
	if err != nil {
		return fmt.Errorf("submit email through OCI Email Delivery: %w", err)
	}
	return nil
}

// optionalString returns nil for an omitted optional OCI content field.
func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return common.String(value)
}
