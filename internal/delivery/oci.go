package delivery

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/mail"
	"strings"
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
		Timeout:   60 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// sendOCI submits an outgoing message through OCI's signed Email Delivery API,
// using SubmitRawEmail when raw MIME, attachments, explicit Date, or explicit Message-ID
// are present, and SubmitEmail for structured messages otherwise.
func sendOCI(ctx context.Context, config OCIConfig, prepared preparedMessage) error {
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
	if requiresOCIRawSubmission(prepared) {
		rawRequest, err := buildOCIRawEmailRequest(config.CompartmentOCID, prepared, &retryPolicy)
		if err != nil {
			return err
		}
		if _, err := client.SubmitRawEmail(ctx, rawRequest); err != nil {
			return fmt.Errorf("submit raw email through OCI Email Delivery: %w", err)
		}
		return nil
	}

	details := buildOCISubmitEmailDetails(config.CompartmentOCID, prepared)
	_, err = client.SubmitEmail(ctx, emaildataplane.SubmitEmailRequest{
		SubmitEmailDetails: details,
		RequestMetadata:    common.RequestMetadata{RetryPolicy: &retryPolicy},
	})
	if err != nil {
		return fmt.Errorf("submit email through OCI Email Delivery: %w", err)
	}
	return nil
}

// requiresOCIRawSubmission reports whether the message needs SubmitRawEmail (message/rfc822).
func requiresOCIRawSubmission(prepared preparedMessage) bool {
	return len(prepared.rawMessage) > 0 ||
		len(prepared.attachments) > 0 ||
		prepared.hasExplicitDate ||
		prepared.hasExplicitMsgID
}

// buildOCISubmitEmailDetails maps a structured preparedMessage to OCI's SubmitEmailDetails model.
func buildOCISubmitEmailDetails(compartmentOCID string, prepared preparedMessage) emaildataplane.SubmitEmailDetails {
	headerFields := make(map[string]string)
	for key, value := range prepared.headers {
		headerFields[key] = value
	}
	if len(prepared.inReplyTo) > 0 {
		headerFields["In-Reply-To"] = strings.Join(prepared.inReplyTo, " ")
	}
	if len(prepared.references) > 0 {
		headerFields["References"] = strings.Join(prepared.references, " ")
	}
	if len(headerFields) == 0 {
		headerFields = nil
	}

	senderAddr := toOCIEmailAddress(prepared.from)
	return emaildataplane.SubmitEmailDetails{
		Sender: &emaildataplane.Sender{
			SenderAddress: &senderAddr,
			CompartmentId: common.String(compartmentOCID),
		},
		Recipients: &emaildataplane.Recipients{
			To:  toOCIEmailAddresses(prepared.to),
			Cc:  toOCIEmailAddresses(prepared.cc),
			Bcc: toOCIEmailAddresses(prepared.bcc),
		},
		ReplyTo:      toOCIEmailAddresses(prepared.replyTo),
		Subject:      common.String(prepared.subject),
		BodyText:     optionalString(prepared.text),
		BodyHtml:     optionalString(prepared.html),
		HeaderFields: headerFields,
	}
}

// toOCIEmailAddress converts a stdlib mail.Address (with optional display name) to an OCI EmailAddress.
func toOCIEmailAddress(addr *mail.Address) emaildataplane.EmailAddress {
	result := emaildataplane.EmailAddress{
		Email: common.String(addr.Address),
	}
	if addr.Name != "" {
		result.Name = common.String(addr.Name)
	}
	return result
}

// toOCIEmailAddresses converts a slice of mail.Address values to OCI EmailAddress structs.
func toOCIEmailAddresses(addresses []*mail.Address) []emaildataplane.EmailAddress {
	if len(addresses) == 0 {
		return nil
	}
	converted := make([]emaildataplane.EmailAddress, len(addresses))
	for i, addr := range addresses {
		converted[i] = toOCIEmailAddress(addr)
	}
	return converted
}

// buildOCIRawEmailRequest serializes prepared as RFC 5322 MIME and wraps it for OCI SubmitRawEmail.
func buildOCIRawEmailRequest(
	compartmentOCID string,
	prepared preparedMessage,
	retryPolicy *common.RetryPolicy,
) (emaildataplane.SubmitRawEmailRequest, error) {
	rawMessage, err := serializePreparedMIME(prepared)
	if err != nil {
		return emaildataplane.SubmitRawEmailRequest{}, err
	}
	contentLength := int64(len(rawMessage))
	request := emaildataplane.SubmitRawEmailRequest{
		ContentType:   emaildataplane.SubmitRawEmailContentTypeRfc822,
		CompartmentId: common.String(compartmentOCID),
		Sender:        common.String(prepared.from.Address),
		Recipients:    append([]string(nil), prepared.envelopeRecipients...),
		ContentLength: &contentLength,
		RawMessage:    readSeekCloser{Reader: bytes.NewReader(rawMessage)},
	}
	if retryPolicy != nil {
		request.RequestMetadata = common.RequestMetadata{RetryPolicy: retryPolicy}
	}
	return request, nil
}

// optionalString returns nil for an omitted optional OCI content field.
func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return common.String(value)
}
