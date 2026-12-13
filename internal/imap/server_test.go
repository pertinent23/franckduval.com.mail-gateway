package imapserver

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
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

// TestFetchAndCopyDistinguishSeqSetFromUIDSet ensures FETCH 1 (UID) is not confused with UID FETCH 1.
func TestFetchAndCopyDistinguishSeqSetFromUIDSet(t *testing.T) {
	service := &testService{}
	session := &Session{
		ctx:          context.Background(),
		email:        "alice@example.test",
		mailbox:      "INBOX",
		subscription: &registry.Subscription{ID: "mail", MailboxURL: "https://subscriber.test/mailbox"},
		service:      service,
	}

	// Sequence-number FETCH asking for the UID data item must send "uid": false.
	if err := session.Fetch(nil, imap.SeqSetNum(1, 2), &imap.FetchOptions{UID: true, Flags: true}); err != nil {
		t.Fatal(err)
	}
	if gotUID, _ := service.lastInput()["uid"].(bool); gotUID {
		t.Fatal("sequence-number FETCH (UID FLAGS) sent uid=true, want uid=false")
	}

	// UID FETCH must send "uid": true.
	if err := session.Fetch(nil, imap.UIDSetNum(10, 20), &imap.FetchOptions{UID: true, Flags: true}); err != nil {
		t.Fatal(err)
	}
	if gotUID, _ := service.lastInput()["uid"].(bool); !gotUID {
		t.Fatal("UID FETCH sent uid=false, want uid=true")
	}

	// COPY vs UID COPY must pass "uid": false vs "uid": true.
	if _, err := session.Copy(imap.SeqSetNum(1), "Archive"); err != nil {
		t.Fatal(err)
	}
	if gotUID, _ := service.lastInput()["uid"].(bool); gotUID {
		t.Fatal("sequence-number COPY sent uid=true, want uid=false")
	}
	if _, err := session.Copy(imap.UIDSetNum(42), "Archive"); err != nil {
		t.Fatal(err)
	}
	if gotUID, _ := service.lastInput()["uid"].(bool); !gotUID {
		t.Fatal("UID COPY sent uid=false, want uid=true")
	}
}

// TestOperationErrorsAndReadOnlyEnforcement checks RFC response codes and EXAMINE protection.
func TestOperationErrorsAndReadOnlyEnforcement(t *testing.T) {
	service := &testService{executeErr: &backend.OperationError{Message: "Mailbox does not exist"}}
	session := &Session{
		ctx:          context.Background(),
		email:        "alice@example.test",
		mailbox:      "INBOX",
		subscription: &registry.Subscription{ID: "mail", MailboxURL: "https://subscriber.test/mailbox"},
		service:      service,
	}

	_, err := session.Copy(imap.SeqSetNum(1), "MissingFolder")
	var imapErr *imap.Error
	if !errors.As(err, &imapErr) || imapErr.Code != imap.ResponseCodeTryCreate {
		t.Fatalf("Copy() to missing mailbox err = %#v, want NO [TRYCREATE]", err)
	}

	session.readOnly = true
	err = session.Store(nil, imap.SeqSetNum(1), &imap.StoreFlags{Op: imap.StoreFlagsAdd, Flags: []imap.Flag{imap.FlagSeen}}, &imap.StoreOptions{})
	if !errors.As(err, &imapErr) || imapErr.Code != imap.ResponseCodeNoPerm {
		t.Fatalf("Store() in read-only mode err = %#v, want NO [NOPERM]", err)
	}
}

// TestPlaintextIMAPLoginWorksWithoutTLSAndHandlesMalformedMultipart exercises live IMAP wire commands.
func TestPlaintextIMAPLoginWorksWithoutTLSAndHandlesMalformedMultipart(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	malformedMultipart := []byte("Content-Type: multipart/mixed; boundary=missing\r\nSubject: Broken\r\n\r\nno boundary parts here\r\n")
	service := &testService{
		fetchResult: []imapMessage{{
			SequenceNumber: 1,
			UID:            99,
			Flags:          []imap.Flag{imap.FlagSeen},
			RFC822Size:     1234,
			Raw:            malformedMultipart,
		}},
	}
	subscriptions := testRegistry{subscription: &registry.Subscription{
		ID:         "mail",
		AuthURL:    "https://subscriber.example.test/auth",
		MailboxURL: "https://subscriber.example.test/mailbox",
	}}
	server := NewServer(subscriptions, service, nil)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	client, err := imapclient.DialInsecure(listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	if err := client.Login("alice@example.test", "secret").Wait(); err != nil {
		t.Fatalf("Login() over plaintext when TLS disabled failed: %v", err)
	}
	if _, err := client.Select("INBOX", nil).Wait(); err != nil {
		t.Fatalf("Select() failed: %v", err)
	}

	// Non-silent STORE must return untagged FETCH (FLAGS).
	stored, err := client.Store(imap.SeqSetNum(1), &imap.StoreFlags{
		Op:    imap.StoreFlagsAdd,
		Flags: []imap.Flag{imap.FlagSeen},
	}, nil).Collect()
	if err != nil || len(stored) != 1 {
		t.Fatalf("non-silent Store() returned (%#v, %v), want 1 untagged FETCH update", stored, err)
	}

	// FETCH (BODYSTRUCTURE ENVELOPE RFC822.SIZE) on empty multipart must not panic or disconnect.
	fetched, err := client.Fetch(imap.SeqSetNum(1), &imap.FetchOptions{
		UID:           true,
		RFC822Size:    true,
		Envelope:      true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
	}).Collect()
	if err != nil || len(fetched) != 1 || fetched[0].RFC822Size != 1234 || fetched[0].BodyStructure == nil {
		t.Fatalf("Fetch() on malformed multipart = (%#v, %v)", fetched, err)
	}
	if !strings.EqualFold(fetched[0].Envelope.Subject, "Broken") {
		t.Fatalf("Envelope.Subject = %q, want Broken", fetched[0].Envelope.Subject)
	}

	_ = client.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after close = %v", err)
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

// TestSelectAndStatusNormalizeZeroUIDMetadataToValidNonZeroNumbers ensures strict clients never receive UIDVALIDITY 0.
func TestSelectAndStatusNormalizeZeroUIDMetadataToValidNonZeroNumbers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	service := &testService{zeroUIDMeta: true}
	subscriptions := testRegistry{subscription: &registry.Subscription{
		ID:         "mailbox",
		AuthURL:    "https://subscriber.example.test/auth",
		MailboxURL: "https://subscriber.example.test/mailbox",
	}}
	server := NewServer(subscriptions, service, nil)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	client, err := imapclient.DialInsecure(listener.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Login("alice@example.test", "secret").Wait(); err != nil {
		t.Fatal(err)
	}
	selected, err := client.Select("INBOX", nil).Wait()
	if err != nil {
		t.Fatalf("Select() with zero subscriber UID metadata failed: %v", err)
	}
	if selected.UIDValidity != 1 || selected.UIDNext != 1 {
		t.Fatalf("Select() UIDValidity=%d UIDNext=%d, want 1 and 1", selected.UIDValidity, selected.UIDNext)
	}
	allStatusOpts := &imap.StatusOptions{
		NumMessages:    true,
		UIDNext:        true,
		UIDValidity:    true,
		NumUnseen:      true,
		NumDeleted:     true,
		Size:           true,
		AppendLimit:    true,
		DeletedStorage: true,
	}
	status, err := client.Status("INBOX", allStatusOpts).Wait()
	if err != nil {
		t.Fatalf("Status() with omitted subscriber pointers failed: %v", err)
	}
	if status.UIDValidity != 1 || status.UIDNext != 1 ||
		status.NumMessages == nil || *status.NumMessages != 0 ||
		status.NumUnseen == nil || *status.NumUnseen != 0 ||
		status.NumDeleted == nil || *status.NumDeleted != 0 ||
		status.Size == nil || *status.Size != 0 ||
		status.DeletedStorage == nil || *status.DeletedStorage != 0 ||
		status.AppendLimit == nil || *status.AppendLimit != appendMaxBytes {
		t.Fatalf("unexpected normalized Status() data: %#v", status)
	}

	mailboxes, err := client.List("", "*", &imap.ListOptions{ReturnStatus: allStatusOpts}).Collect()
	if err != nil {
		t.Fatalf("List(RETURN STATUS) with omitted subscriber pointers failed: %v", err)
	}
	if len(mailboxes) != 1 || mailboxes[0].Status == nil || mailboxes[0].Status.Mailbox != "INBOX" {
		t.Fatalf("unexpected List(RETURN STATUS) result: %#v", mailboxes)
	}

	// Also verify raw IMAP4rev1 STATUS (... RECENT ...) and LIST RETURN (STATUS (... RECENT ...))
	// sent by Thunderbird / Outlook / Apple Mail when subscriber omits num_recent.
	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	rawReader := bufio.NewReader(rawConn)
	if _, err := rawReader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write([]byte("A1 LOGIN alice@example.test secret\r\n"))
	if line, err := rawReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "A1 OK") {
		t.Fatalf("raw LOGIN = (%q, %v)", line, err)
	}
	_, _ = rawConn.Write([]byte("A2 STATUS \"INBOX\" (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN DELETED SIZE APPENDLIMIT DELETED-STORAGE)\r\n"))
	statusLine, err := rawReader.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "RECENT 0") {
		t.Fatalf("raw STATUS untagged = (%q, %v), want RECENT 0", statusLine, err)
	}
	if okLine, err := rawReader.ReadString('\n'); err != nil || !strings.HasPrefix(okLine, "A2 OK") {
		t.Fatalf("raw STATUS tagged = (%q, %v), want A2 OK", okLine, err)
	}
	_, _ = rawConn.Write([]byte("A3 LIST \"\" \"*\" RETURN (STATUS (MESSAGES RECENT UNSEEN))\r\n"))
	for {
		line, err := rawReader.ReadString('\n')
		if err != nil {
			t.Fatalf("raw LIST RETURN STATUS failed: %v", err)
		}
		if strings.HasPrefix(line, "A3 ") {
			if !strings.HasPrefix(line, "A3 OK") {
				t.Fatalf("raw LIST RETURN STATUS tagged = %q, want A3 OK", line)
			}
			break
		}
	}
	_ = rawConn.Close()

	_ = client.Close()
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Serve() error after close = %v", err)
	}
}
