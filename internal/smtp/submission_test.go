package smtpserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

type testSubmissionClient struct {
	mu           sync.Mutex
	authEndpoint string
	authProtocol string
	authEmail    string
	authUsername string
	authPassword string
	submitURL    string
	submission   backend.SubmissionRequest
	response     backend.DeliveryResponse
	authErr      error
	submitErr    error
}

func (client *testSubmissionClient) Authenticate(
	_ context.Context,
	endpoint, protocol, email, username, password string,
) error {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.authEndpoint = endpoint
	client.authProtocol = protocol
	client.authEmail = email
	client.authUsername = username
	client.authPassword = password
	return client.authErr
}

func (client *testSubmissionClient) Submit(
	_ context.Context,
	endpoint string,
	input backend.SubmissionRequest,
) (backend.DeliveryResponse, error) {
	client.mu.Lock()
	defer client.mu.Unlock()
	client.submitURL = endpoint
	client.submission = input
	return client.response, client.submitErr
}

type testSubmissionSnapshot struct {
	authEndpoint string
	authProtocol string
	authEmail    string
	authUsername string
	authPassword string
	submitURL    string
	submission   backend.SubmissionRequest
}

func (client *testSubmissionClient) snapshot() testSubmissionSnapshot {
	client.mu.Lock()
	defer client.mu.Unlock()
	return testSubmissionSnapshot{
		authEndpoint: client.authEndpoint,
		authProtocol: client.authProtocol,
		authEmail:    client.authEmail,
		authUsername: client.authUsername,
		authPassword: client.authPassword,
		submitURL:    client.submitURL,
		submission:   client.submission,
	}
}

// TestSMTPSubmissionAuthenticatesOverSTARTTLSAndRoutesOutgoingMail checks the Gmail submission path.
func TestSMTPSubmissionAuthenticatesOverSTARTTLSAndRoutesOutgoingMail(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverTLS := certServer.TLS.Clone()
	serverTLS.NextProtos = nil
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	subscription := &registry.Subscription{
		AuthURL:     "https://subscriber.example.test/auth",
		OutboundURL: "https://subscriber.example.test/outbound",
	}
	submissionClient := &testSubmissionClient{response: backend.DeliveryResponse{Accepted: true}}
	server := NewSubmissionServer(testRegistry{subscription: subscription}, submissionClient)
	server.TLSConfig = serverTLS
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	plaintextConnection, err := smtp.Dial(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if plaintextConnection.SupportsAuth("PLAIN") {
		t.Fatal("SMTP submission advertised AUTH PLAIN before STARTTLS")
	}
	_ = plaintextConnection.Quit()

	connection, err := smtp.DialStartTLS(listener.Addr().String(), &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()

	if err := connection.Auth(sasl.NewLoginClient("alice@example.test", "secret")); err != nil {
		t.Fatal(err)
	}
	if err := connection.Mail("alice@example.test", nil); err != nil {
		t.Fatal(err)
	}
	if err := connection.Rcpt("bob@example.net", nil); err != nil {
		t.Fatal(err)
	}
	data, err := connection.Data()
	if err != nil {
		t.Fatal(err)
	}
	message := "Subject: submission test\r\n\r\nbody\r\n"
	if _, err := io.WriteString(data, message); err != nil {
		t.Fatal(err)
	}
	if err := data.Close(); err != nil {
		t.Fatal(err)
	}

	snapshot := submissionClient.snapshot()
	if snapshot.authEndpoint != subscription.AuthURL ||
		snapshot.authProtocol != "smtp" ||
		snapshot.authEmail != "alice@example.test" ||
		snapshot.authUsername != "alice@example.test" ||
		snapshot.authPassword != "secret" {
		t.Fatalf("unexpected authentication callback: %#v", snapshot)
	}
	if snapshot.submitURL != subscription.OutboundURL ||
		snapshot.submission.Protocol != "smtp" ||
		snapshot.submission.Email != "alice@example.test" ||
		snapshot.submission.Sender != "alice@example.test" ||
		len(snapshot.submission.Recipients) != 1 ||
		snapshot.submission.Recipients[0] != "bob@example.net" ||
		string(snapshot.submission.Raw) != message ||
		snapshot.submission.MessageID == "" {
		t.Fatalf("unexpected outbound callback: %#v", snapshot)
	}

	_ = connection.Quit()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after close = %v", err)
	}
}

// TestSMTPSubmissionAuthenticatesOverImplicitTLS checks the SMTPS listener path.
func TestSMTPSubmissionAuthenticatesOverImplicitTLS(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverTLS := certServer.TLS.Clone()
	serverTLS.NextProtos = nil
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := tls.NewListener(rawListener, serverTLS)
	defer listener.Close()

	submissionClient := &testSubmissionClient{}
	server := NewSubmissionServer(testRegistry{subscription: &registry.Subscription{
		AuthURL:     "https://subscriber.example.test/auth",
		OutboundURL: "https://subscriber.example.test/outbound",
	}}, submissionClient)
	server.TLSConfig = serverTLS
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	connection, err := smtp.DialTLS(listener.Addr().String(), &tls.Config{
		RootCAs:    roots,
		MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.Auth(sasl.NewPlainClient("", "alice@example.test", "secret")); err != nil {
		t.Fatal(err)
	}
	if err := connection.Quit(); err != nil {
		t.Fatal(err)
	}

	snapshot := submissionClient.snapshot()
	if snapshot.authProtocol != "smtp" || snapshot.authEmail != "alice@example.test" {
		t.Fatalf("unexpected authentication callback: %#v", snapshot)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after close = %v", err)
	}
}

// TestSMTPSubmissionRejectsUnauthenticatedAndSpoofedSenders ensures SMTP AUTH cannot be bypassed.
func TestSMTPSubmissionRejectsUnauthenticatedAndSpoofedSenders(t *testing.T) {
	session := &SubmissionSession{
		registry: testRegistry{subscription: &registry.Subscription{AuthURL: "https://auth.test"}},
		client:   &testSubmissionClient{},
	}
	if err := session.Mail("alice@example.test", nil); !errors.Is(err, smtp.ErrAuthRequired) {
		t.Fatalf("Mail() before AUTH error = %v, want authentication required", err)
	}

	session.subscription = &registry.Subscription{}
	session.email = "alice@example.test"
	err := session.Mail("attacker@example.net", nil)
	var smtpErr *smtp.SMTPError
	if !errors.As(err, &smtpErr) || smtpErr.Code != 553 {
		t.Fatalf("spoofed Mail() error = %v, want SMTP 553", err)
	}
}

// TestSMTPSubmissionDoesNotAllowAuthWithoutOutboundCallback denies accounts without a send route.
func TestSMTPSubmissionDoesNotAllowAuthWithoutOutboundCallback(t *testing.T) {
	session := &SubmissionSession{
		ctx:      context.Background(),
		registry: testRegistry{subscription: &registry.Subscription{AuthURL: "https://auth.test"}},
		client:   &testSubmissionClient{},
	}
	server, err := session.Auth(sasl.Plain)
	if err != nil {
		t.Fatal(err)
	}
	challenge, done, err := server.Next([]byte("\x00alice@example.test\x00secret"))
	if !errors.Is(err, smtp.ErrAuthFailed) || !done || len(challenge) != 0 {
		t.Fatalf("AUTH without outbound_url = (%q, %v, %v), want authentication failure", challenge, done, err)
	}
}

// TestSMTPSubmissionHandlesEmptyInitialLoginIDNRecipientAndSizeErrors checks RFC edge cases.
func TestSMTPSubmissionHandlesEmptyInitialLoginIDNRecipientAndSizeErrors(t *testing.T) {
	subscription := &registry.Subscription{
		AuthURL:     "https://subscriber.example.test/auth",
		OutboundURL: "https://subscriber.example.test/outbound",
	}
	submissionClient := &testSubmissionClient{response: backend.DeliveryResponse{Accepted: true}}
	session := &SubmissionSession{
		ctx:      context.Background(),
		cancel:   func() {},
		registry: testRegistry{subscription: subscription},
		client:   submissionClient,
	}

	// RFC 4954 §4: AUTH LOGIN = passes a non-nil empty []byte{} initial response and must prompt Username:.
	saslServer, err := session.Auth(sasl.Login)
	if err != nil {
		t.Fatal(err)
	}
	challenge, done, err := saslServer.Next([]byte{})
	if err != nil || done || string(challenge) != "Username:" {
		t.Fatalf("AUTH LOGIN empty initial response = (%q, %v, %v), want Username: challenge", challenge, done, err)
	}
	challenge, done, err = saslServer.Next([]byte("alice@bücher.example"))
	if err != nil || done || string(challenge) != "Password:" {
		t.Fatalf("AUTH LOGIN username step = (%q, %v, %v), want Password: challenge", challenge, done, err)
	}
	if _, done, err = saslServer.Next([]byte("secret")); err != nil || !done {
		t.Fatalf("AUTH LOGIN password step = (%v, %v), want success", done, err)
	}

	// Punycode MAIL FROM must match a Unicode-authenticated IDN account.
	if err := session.Mail("ALICE@xn--bcher-kva.example", nil); err != nil {
		t.Fatalf("Mail() Punycode for Unicode login error = %v, want nil", err)
	}

	// Empty or malformed RCPT TO must be rejected with 553.
	var smtpErr *smtp.SMTPError
	if err := session.Rcpt("", nil); !errors.As(err, &smtpErr) || smtpErr.Code != 553 {
		t.Fatalf("Rcpt(\"\") error = %v, want SMTP 553", err)
	}
	if err := session.Rcpt("bob@example.net", nil); err != nil {
		t.Fatalf("Rcpt(valid) error = %v", err)
	}

	// ErrDataTooLarge from go-smtp's wire reader must map to permanent 552, not temporary 451.
	err = session.Data(errReader{err: smtp.ErrDataTooLarge})
	if !errors.As(err, &smtpErr) || smtpErr.Code != 552 {
		t.Fatalf("Data(ErrDataTooLarge) error = %v, want SMTP 552", err)
	}
}

type errReader struct {
	err error
}

func (reader errReader) Read([]byte) (int, error) {
	return 0, reader.err
}
