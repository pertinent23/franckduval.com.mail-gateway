package delivery

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type ExternalSMTPConfig struct {
	Host        string
	Port        int
	Security    string
	Username    string
	Password    string
	AccessToken string
}

type xoauth2Auth struct {
	username string
	token    string
}

func (auth xoauth2Auth) Start(*smtp.ServerInfo) (string, []byte, error) {
	value := "user=" + auth.username + "\x01auth=Bearer " + auth.token + "\x01\x01"
	return "XOAUTH2", []byte(value), nil
}

func (xoauth2Auth) Next([]byte, bool) ([]byte, error) {
	return []byte{}, nil
}

func SendExternalSMTP(ctx context.Context, config ExternalSMTPConfig, message Message) error {
	prepared, err := prepareMessage(message)
	if err != nil {
		return validationError(err)
	}
	if strings.TrimSpace(config.Host) == "" || config.Port < 1 || config.Port > 65535 ||
		config.Username == "" || (config.Password == "") == (config.AccessToken == "") {
		return validationError(errors.New("external SMTP host, port, username, and exactly one credential are required"))
	}
	if config.Security != "implicit_tls" && config.Security != "starttls" {
		return validationError(errors.New("external SMTP security must be implicit_tls or starttls"))
	}
	body, err := serializePreparedMIME(prepared)
	if err != nil {
		return err
	}

	address := net.JoinHostPort(config.Host, strconv.Itoa(config.Port))
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return fmt.Errorf("connect to external SMTP server: %w", err)
	}
	defer connection.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := connection.SetDeadline(deadline); err != nil {
			return fmt.Errorf("set external SMTP deadline: %w", err)
		}
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = connection.SetDeadline(time.Now())
	})
	defer stopCancel()

	if config.Security == "implicit_tls" {
		secure := tls.Client(connection, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: config.Host,
		})
		if err := secure.HandshakeContext(ctx); err != nil {
			return fmt.Errorf("start external SMTP TLS: %w", err)
		}
		connection = secure
	}
	client, err := smtp.NewClient(connection, config.Host)
	if err != nil {
		return fmt.Errorf("start external SMTP session: %w", err)
	}
	defer client.Close()
	if config.Security == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("external SMTP server does not support STARTTLS")
		}
		if err := client.StartTLS(&tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: config.Host,
		}); err != nil {
			return fmt.Errorf("start external SMTP TLS: %w", err)
		}
	}
	var auth smtp.Auth
	if config.AccessToken != "" {
		auth = xoauth2Auth{username: config.Username, token: config.AccessToken}
	} else {
		auth = smtp.PlainAuth("", config.Username, config.Password, config.Host)
	}
	if err := client.Auth(auth); err != nil {
		return fmt.Errorf("authenticate to external SMTP server: %w", err)
	}
	if err := client.Mail(prepared.from.Address); err != nil {
		return fmt.Errorf("set external SMTP sender: %w", err)
	}
	for _, recipient := range prepared.envelopeRecipients {
		if err := client.Rcpt(recipient); err != nil {
			return fmt.Errorf("set external SMTP recipient %s: %w", recipient, err)
		}
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("start external SMTP message data: %w", err)
	}
	if _, err := io.Copy(writer, bytes.NewReader(body)); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write external SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish external SMTP message: %w", err)
	}
	_ = client.Quit()
	return nil
}

func normalizedAddress(value string) (string, error) {
	address, err := mail.ParseAddress(value)
	if err != nil {
		return "", err
	}
	return strings.ToLower(address.Address), nil
}
