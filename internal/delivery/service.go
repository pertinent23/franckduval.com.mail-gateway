package delivery

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
)

// Service validates and sends outgoing email requests.
type Service struct{}

// Send validates a message and delivers it through the requested OCI transport.
func (Service) Send(ctx context.Context, request Request) error {
	from, err := parseAddress(request.Data.From)
	if err != nil {
		return fmt.Errorf("invalid from address: %w", err)
	}
	to, err := parseAddress(request.Data.To)
	if err != nil {
		return fmt.Errorf("invalid to address: %w", err)
	}
	if strings.ContainsAny(request.Data.Subject, "\r\n") {
		return errors.New("subject must not contain line breaks")
	}
	if request.Data.Subject == "" {
		return errors.New("subject is required")
	}
	if request.Data.Text == "" && request.Data.HTML == "" {
		return errors.New("text or html body is required")
	}
	request.Data.From = from.Address
	request.Data.To = to.Address

	switch request.Method {
	case "smtp":
		host := strings.ToLower(request.Config.SMTP.Host)
		if !strings.HasPrefix(host, "smtp.email.") || !strings.HasSuffix(host, ".oci.oraclecloud.com") {
			return errors.New("smtp host must be an OCI Email Delivery endpoint")
		}
		if request.Config.SMTP.Port != 587 || request.Config.SMTP.Username == "" || request.Config.SMTP.Password == "" {
			return errors.New("smtp port 587, username, and password are required")
		}
		return sendSMTP(ctx, request.Config.SMTP, request.Data)
	case "http":
		if request.Config.HTTP.TenancyOCID == "" || request.Config.HTTP.UserOCID == "" ||
			request.Config.HTTP.Region == "" || request.Config.HTTP.Fingerprint == "" ||
			request.Config.HTTP.PrivateKey == "" || request.Config.HTTP.CompartmentOCID == "" {
			return errors.New("OCI tenancy_ocid, user_ocid, region, fingerprint, private_key, and compartment_ocid are required")
		}
		return sendOCI(ctx, request.Config.HTTP, request.Data)
	default:
		return fmt.Errorf("method must be either http or smtp")
	}
}

// parseAddress validates a single ASCII email address without allowing header injection.
func parseAddress(value string) (*mail.Address, error) {
	if strings.ContainsAny(value, "\r\n") {
		return nil, errors.New("address must not contain line breaks")
	}
	address, err := mail.ParseAddress(value)
	if err != nil {
		return nil, err
	}
	if address.Address == "" || strings.ContainsAny(address.Address, ",;") {
		return nil, errors.New("exactly one email address is required")
	}
	parts := strings.Split(address.Address, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("email address must contain one local part and one domain")
	}
	for _, char := range address.Address {
		if char > 127 {
			return nil, errors.New("email address must contain ASCII characters only")
		}
	}
	return address, nil
}
