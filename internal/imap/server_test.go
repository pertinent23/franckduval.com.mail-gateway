package imapserver

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	imapserverlib "github.com/emersion/go-imap/v2/imapserver"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// TestLoginRoutesMailboxRequestToMatchedSubscription verifies auth and mailbox routing.
func TestLoginRoutesMailboxRequestToMatchedSubscription(t *testing.T) {
	service := &testService{}
	subscription := &registry.Subscription{
		ID:         "mail",
		AuthURL:    "https://subscriber.example.test/auth",
		MailboxURL: "https://subscriber.example.test/mailbox",
	}
	session := &Session{
		ctx:      context.Background(),
		registry: testRegistry{subscription: subscription},
		service:  service,
	}

	if err := session.Login("alice@example.test", "secret"); err != nil {
		t.Fatal(err)
	}
	data, err := session.Status("INBOX", &imap.StatusOptions{NumMessages: true})
	if err != nil {
		t.Fatal(err)
	}
	if data.Mailbox != "INBOX" || data.NumMessages == nil || *data.NumMessages != 3 || data.UIDValidity != 12 {
		t.Fatalf("unexpected STATUS data: %#v", data)
	}
	snapshot := service.snapshot()
	if snapshot.authEndpoint != subscription.AuthURL || snapshot.authProtocol != "imap" ||
		snapshot.authEmail != "alice@example.test" || snapshot.authUsername != "alice@example.test" ||
		snapshot.authPassword != "secret" {
		t.Fatalf("unexpected authentication request: %#v", snapshot)
	}
	if snapshot.endpoint != subscription.MailboxURL || snapshot.protocol != "imap" ||
		snapshot.email != "alice@example.test" || snapshot.operation != "STATUS" {
		t.Fatalf("unexpected mailbox request: %#v", snapshot)
	}
}

// TestLoginDistinguishesRejectedCredentialsFromBackendFailure checks IMAP error mapping.
func TestLoginDistinguishesRejectedCredentialsFromBackendFailure(t *testing.T) {
	subscription := &registry.Subscription{AuthURL: "https://subscriber.test/auth"}
	session := &Session{
		ctx:      context.Background(),
		registry: testRegistry{subscription: subscription},
		service:  &testService{authErr: backend.ErrUnauthorized},
	}
	if err := session.Login("alice@example.test", "wrong"); !errors.Is(err, imapserverlib.ErrAuthFailed) {
		t.Fatalf("Login() error = %v, want authentication failure", err)
	}

	serviceErr := errors.New("subscriber unavailable")
	session.service = &testService{authErr: serviceErr}
	if err := session.Login("alice@example.test", "secret"); err == nil || errors.Is(err, imapserverlib.ErrAuthFailed) {
		t.Fatalf("Login() error = %v, want a distinct backend failure", err)
	}
}

// TestSearchCriteriaMarshalsAsSnakeCase checks the callback's nested search payload.
func TestSearchCriteriaMarshalsAsSnakeCase(t *testing.T) {
	criteria := marshalSearchCriteria(&imap.SearchCriteria{
		SeqNum:  []imap.SeqSet{imap.SeqSetNum(1, 3)},
		UID:     []imap.UIDSet{imap.UIDSetNum(9)},
		NotFlag: []imap.Flag{imap.FlagSeen},
		Header:  []imap.SearchCriteriaHeaderField{{Key: "subject", Value: "hello"}},
	})
	if len(criteria.SeqNum) != 1 || criteria.SeqNum[0] != "1,3" ||
		len(criteria.UID) != 1 || criteria.UID[0] != "9" ||
		len(criteria.NotFlag) != 1 || criteria.Header[0].Key != "subject" {
		t.Fatalf("unexpected search payload: %#v", criteria)
	}
}

// TestIMAPServerAuthenticatesOverImplicitTLS exercises login over a TLS listener.
func TestIMAPServerAuthenticatesOverImplicitTLS(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverTLS := certServer.TLS.Clone()
	serverTLS.NextProtos = nil
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	listener, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	service := &testService{}
	subscriptions := testRegistry{subscription: &registry.Subscription{
		AuthURL:    "https://subscriber.example.test/auth",
		MailboxURL: "https://subscriber.example.test/mailbox",
	}}
	server := NewServer(subscriptions, service, serverTLS)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	client, err := imapclient.DialTLS(listener.Addr().String(), &imapclient.Options{
		TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Login("alice@example.test", "secret").Wait(); err != nil {
		t.Fatal(err)
	}
	snapshot := service.snapshot()
	if snapshot.authEmail != "alice@example.test" || snapshot.authPassword != "secret" {
		t.Fatalf("unexpected authentication request: %#v", snapshot)
	}
	_ = client.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after close = %v", err)
	}
}
