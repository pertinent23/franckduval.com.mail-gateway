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
		return validationError(fmt.Errorf("invalid from address: %w", err))
	}
	to, err := parseAddress(request.Data.To)
	if err != nil {
		return validationError(fmt.Errorf("invalid to address: %w", err))
	}
	if strings.ContainsAny(request.Data.Subject, "\r\n") {
		return validationError(errors.New("subject must not contain line breaks"))
	}
	if strings.TrimSpace(request.Data.Subject) == "" {
		return validationError(errors.New("subject is required"))
	}
	if request.Data.Text == "" && request.Data.HTML == "" {
		return validationError(errors.New("text or html body is required"))
	}
	request.Data.From = from.Address
	request.Data.To = to.Address

	switch request.Method {
	case "smtp":
		host := strings.ToLower(strings.TrimSpace(request.Config.SMTP.Host))
		if !isValidOCISMTPHost(host) {
			return validationError(errors.New("smtp host must be an OCI Email Delivery endpoint"))
		}
		if request.Config.SMTP.Port != 587 || request.Config.SMTP.Username == "" || request.Config.SMTP.Password == "" {
			return validationError(errors.New("smtp port 587, username, and password are required"))
		}
		request.Config.SMTP.Host = host
		return sendSMTP(ctx, request.Config.SMTP, request.Data)
	case "http":
		if request.Config.HTTP.TenancyOCID == "" || request.Config.HTTP.UserOCID == "" ||
			request.Config.HTTP.Region == "" || request.Config.HTTP.Fingerprint == "" ||
			request.Config.HTTP.PrivateKey == "" || request.Config.HTTP.CompartmentOCID == "" {
			return validationError(errors.New("OCI tenancy_ocid, user_ocid, region, fingerprint, private_key, and compartment_ocid are required"))
		}
		return sendOCI(ctx, request.Config.HTTP, request.Data)
	default:
		return validationError(errors.New("method must be either http or smtp"))
	}
}

// validationError wraps err as a request validation failure.
func validationError(err error) error {
	return &ValidationError{Err: err}
}

// isValidOCISMTPHost checks that host matches smtp.email.<region>.oci.oraclecloud.com.
func isValidOCISMTPHost(host string) bool {
	const (
		prefix = "smtp.email."
		suffix = ".oci.oraclecloud.com"
	)
	if !strings.HasPrefix(host, prefix) || !strings.HasSuffix(host, suffix) {
		return false
	}
	region := host[len(prefix) : len(host)-len(suffix)]
	if len(region) == 0 || len(region) > 63 || region[0] == '-' || region[len(region)-1] == '-' {
		return false
	}
	for _, char := range region {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
			return false
		}
	}
	return true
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
		if char <= 32 || char > 126 {
			return nil, errors.New("email address must contain printable ASCII characters only")
		}
	}
	return address, nil
}
