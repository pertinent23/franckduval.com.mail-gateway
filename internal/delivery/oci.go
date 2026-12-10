package delivery

import (
	"context"
	"fmt"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/emaildataplane"
)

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
	client, err := emaildataplane.NewEmailDPClientWithConfigurationProvider(provider)
	if err != nil {
		return fmt.Errorf("create OCI Email Delivery client: %w", err)
	}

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
