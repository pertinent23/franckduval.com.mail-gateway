package observer

import (
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"
)

type Protocol string

const (
	ProtocolIMAP Protocol = "imap"
	ProtocolPOP3 Protocol = "pop3"
)

type SecurityMode string

const (
	SecurityImplicitTLS SecurityMode = "implicit_tls"
	SecurityStartTLS    SecurityMode = "starttls"
)

type State string

const (
	StateWaitingCredentials State = "waiting_credentials"
	StateActive             State = "active"
	StateCredentialsNeeded  State = "credentials_required"
	StateUnavailable        State = "unavailable"
)

type Endpoint struct {
	Host     string       `json:"host"`
	Port     int          `json:"port"`
	Security SecurityMode `json:"security"`
}

type FolderCursor struct {
	UIDValidity uint32   `json:"uid_validity"`
	LastUID     uint32   `json:"last_uid"`
	UIDLs       []string `json:"uidls,omitempty"`
	Initialized bool     `json:"initialized,omitempty"`
}

type Observer struct {
	ID                  string                  `json:"id"`
	Email               string                  `json:"email"`
	Protocol            Protocol                `json:"protocol"`
	Mailbox             Endpoint                `json:"mailbox"`
	SMTP                Endpoint                `json:"smtp"`
	ServiceURL          string                  `json:"service_url"`
	MailboxURL          string                  `json:"mailbox_url"`
	PollIntervalSeconds int                     `json:"poll_interval_seconds,omitempty"`
	State               State                   `json:"state"`
	StateMessage        string                  `json:"state_message,omitempty"`
	UpdatedAt           time.Time               `json:"updated_at"`
	Cursors             map[string]FolderCursor `json:"cursors,omitempty"`
}

type Credentials struct {
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"`
	AccessToken string `json:"access_token,omitempty"`
}

func (observer Observer) Validate() error {
	if strings.TrimSpace(observer.ID) == "" {
		return errors.New("observer ID is required")
	}
	if strings.ContainsAny(observer.ID, "/\r\n\x00") {
		return errors.New("observer ID contains invalid characters")
	}
	if _, err := mail.ParseAddress(observer.Email); err != nil {
		return errors.New("observer email must be a valid address")
	}
	switch observer.Protocol {
	case ProtocolIMAP, ProtocolPOP3:
	default:
		return errors.New("protocol must be imap or pop3")
	}
	if err := validateEndpoint("mailbox", observer.Mailbox); err != nil {
		return err
	}
	if err := validateEndpoint("smtp", observer.SMTP); err != nil {
		return err
	}
	if err := validateCallbackURL("service_url", observer.ServiceURL); err != nil {
		return err
	}
	if err := validateCallbackURL("mailbox_url", observer.MailboxURL); err != nil {
		return err
	}
	if observer.Protocol == ProtocolPOP3 {
		if observer.PollIntervalSeconds < 10 || observer.PollIntervalSeconds > 86400 {
			return errors.New("POP3 poll_interval_seconds must be between 10 and 86400")
		}
	} else if observer.PollIntervalSeconds != 0 {
		return errors.New("poll_interval_seconds is only valid for POP3 observers")
	}
	return nil
}

func (credentials Credentials) Validate() error {
	if strings.TrimSpace(credentials.Username) == "" {
		return errors.New("username is required")
	}
	if (credentials.Password == "") == (credentials.AccessToken == "") {
		return errors.New("provide exactly one of password or access_token")
	}
	if strings.ContainsAny(credentials.Username, "\r\n\x00") ||
		strings.ContainsAny(credentials.Password, "\r\n\x00") ||
		strings.ContainsAny(credentials.AccessToken, "\r\n\x00") {
		return errors.New("credentials must not contain line breaks or NUL")
	}
	return nil
}

func validateEndpoint(name string, endpoint Endpoint) error {
	if strings.TrimSpace(endpoint.Host) == "" ||
		strings.ContainsAny(endpoint.Host, " \t\r\n\x00/") {
		return fmt.Errorf("%s.host is required and must be a hostname", name)
	}
	if endpoint.Port < 1 || endpoint.Port > 65535 {
		return fmt.Errorf("%s.port must be between 1 and 65535", name)
	}
	if endpoint.Security != SecurityImplicitTLS && endpoint.Security != SecurityStartTLS {
		return fmt.Errorf("%s.security must be implicit_tls or starttls", name)
	}
	return nil
}

func validateCallbackURL(name, raw string) error {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" || parsed.User != nil {
		return fmt.Errorf("%s must be an absolute HTTP or HTTPS URL", name)
	}
	return nil
}

func cloneObserver(source Observer) Observer {
	clone := source
	if source.Cursors != nil {
		clone.Cursors = make(map[string]FolderCursor, len(source.Cursors))
		for mailbox, cursor := range source.Cursors {
			cursor.UIDLs = append([]string(nil), cursor.UIDLs...)
			clone.Cursors[mailbox] = cursor
		}
	}
	return clone
}

func normalizedEmail(value string) string {
	address, err := mail.ParseAddress(value)
	if err != nil {
		return ""
	}
	return strings.ToLower(address.Address)
}
