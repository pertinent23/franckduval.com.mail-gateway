package pop3

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// TestAuthenticationAndSessionLocalDeletion validates login and QUIT-only deletion commit.
func TestAuthenticationAndSessionLocalDeletion(t *testing.T) {
	service := &testService{}
	server, matcher := testServer(service)
	client := newPipeClient(t, server)
	defer client.conn.Close()

	authenticate(t, client)
	if matcher.email != "user@example.test" {
		t.Fatalf("matched email = %q", matcher.email)
	}
	if !reflect.DeepEqual(service.authArgs, []string{
		"https://auth.test", Protocol, "user@example.test", "user@example.test", "secret with spaces",
	}) {
		t.Fatalf("authentication args = %#v", service.authArgs)
	}

	if got := client.command(t, "DELE 1"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("DELE response = %q", got)
	}
	if got := client.command(t, "STAT"); got != "+OK 1 20" {
		t.Fatalf("STAT after DELE = %q", got)
	}
	if got := client.command(t, "RSET"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("RSET response = %q", got)
	}
	if got := client.command(t, "DELE 2"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("DELE response = %q", got)
	}

	if len(service.operations) > 0 && service.operations[len(service.operations)-1] == "DELE" {
		t.Fatal("DELE was committed before QUIT")
	}
	if got := client.command(t, "QUIT"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("QUIT response = %q", got)
	}
	if !reflect.DeepEqual(service.operations[len(service.operations)-1:], []string{"QUIT"}) {
		t.Fatalf("final operations = %#v, want one atomic QUIT operation", service.operations)
	}
	if input, ok := service.lastInput.(QuitInput); !ok || !reflect.DeepEqual(input.DeletedIDs, []int{2}) {
		t.Fatalf("QUIT input = %#v, want deleted_ids [2]", service.lastInput)
	}
}

// TestUserPreventsEnumerationAndPassPreservesLeadingSpaces verifies POP3 security and RFC 1939 parsing.
func TestUserPreventsEnumerationAndPassPreservesLeadingSpaces(t *testing.T) {
	service := &testService{}
	server, _ := testServer(service)
	client := newPipeClient(t, server)
	defer client.conn.Close()

	// Unknown user must not be revealed at USER time; rejection happens generically at PASS.
	if got := client.command(t, "USER nonexistent@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("USER unknown response = %q, want generic +OK", got)
	}
	if got := client.command(t, "PASS anything"); got != "-ERR authentication failed" {
		t.Fatalf("PASS unknown response = %q, want -ERR authentication failed", got)
	}

	// Password starting with spaces must keep those leading spaces after "PASS ".
	if got := client.command(t, "USER user@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("USER response = %q", got)
	}
	if got := client.command(t, "PASS   leading-space"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("PASS response = %q", got)
	}
	if len(service.authArgs) != 5 || service.authArgs[4] != "  leading-space" {
		t.Fatalf("captured password = %#v, want two leading spaces preserved", service.authArgs)
	}
}

// TestQuitFailureStillClosesSessionAndStatClampsNegativeSize verifies RFC 1939 §6 and STAT bounds.
func TestQuitFailureStillClosesSessionAndStatClampsNegativeSize(t *testing.T) {
	service := &testService{failQuit: true, statSize: 5}
	server, _ := testServer(service)
	client := newPipeClient(t, server)
	defer client.conn.Close()

	authenticate(t, client)
	if got := client.command(t, "DELE 2"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("DELE response = %q", got)
	}
	if got := client.command(t, "STAT"); got != "+OK 1 0" {
		t.Fatalf("STAT clamped response = %q, want +OK 1 0", got)
	}
	if got := client.command(t, "QUIT"); !strings.HasPrefix(got, "-ERR") {
		t.Fatalf("failed QUIT response = %q, want -ERR", got)
	}
	if _, err := client.reader.ReadByte(); err == nil {
		t.Fatal("connection remained open after failed QUIT in TRANSACTION state")
	}
}

// TestGracefulShutdownDrainsActiveSession verifies Server.Shutdown waits for active POP3 sessions.
func TestGracefulShutdownDrainsActiveSession(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	service := &testService{}
	server, _ := testServer(service)
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	conn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	greeting := make([]byte, 64)
	if _, err := conn.Read(greeting); err != nil {
		t.Fatal(err)
	}

	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = conn.Write([]byte("QUIT\r\n"))
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown() error = %v", err)
	}
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve() error after Shutdown = %v", err)
	}
}

// TestRetrDotStuffingAndUidl verifies unique IDs and POP3 line escaping.
func TestRetrDotStuffingAndUidl(t *testing.T) {
	service := &testService{}
	server, _ := testServer(service)
	client := newPipeClient(t, server)
	defer client.conn.Close()
	if got := client.command(t, "CAPA"); got != "+OK Capability list follows" {
		t.Fatalf("CAPA response = %q", got)
	}
	if got := client.readLine(t); got != "USER" {
		t.Fatalf("first capability = %q", got)
	}
	for range 3 {
		client.readLine(t)
	}
	if got := client.readLine(t); got != "." {
		t.Fatalf("CAPA terminator = %q", got)
	}
	authenticate(t, client)

	if got := client.command(t, "UIDL 1"); got != "+OK 1 uid-1" {
		t.Fatalf("UIDL response = %q", got)
	}
	if got := client.command(t, "RETR 1"); got != "+OK 15 octets" {
		t.Fatalf("RETR response = %q", got)
	}
	if got := client.readLine(t); got != "..hello" {
		t.Fatalf("stuffed line = %q", got)
	}
	if got := client.readLine(t); got != "body" {
		t.Fatalf("message line = %q", got)
	}
	if got := client.readLine(t); got != "." {
		t.Fatalf("terminator = %q", got)
	}
}

// TestFailedAuthenticationDoesNotRevealError checks that backend details remain hidden.
func TestFailedAuthenticationDoesNotRevealError(t *testing.T) {
	service := &testService{failAuth: true}
	server, _ := testServer(service)
	client := newPipeClient(t, server)
	defer client.conn.Close()
	if got := client.command(t, "USER user@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("USER response = %q", got)
	}
	if got := client.command(t, "PASS private-password"); got != "-ERR authentication failed" {
		t.Fatalf("PASS response = %q", got)
	}
}

// TestAuthenticationRequiresTLSWhenTLSIsConfigured prevents cleartext credentials.
func TestAuthenticationRequiresTLSWhenTLSIsConfigured(t *testing.T) {
	service := &testService{}
	matcher := &testMatcher{subscription: &registry.Subscription{
		AuthURL:    "https://auth.test",
		MailboxURL: "https://mailbox.test",
	}}
	server := NewServer(matcher, service, Config{TLSConfig: &tls.Config{}})
	client := newPipeClient(t, server)
	defer client.conn.Close()

	if got := client.command(t, "USER user@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("USER response = %q", got)
	}
	if got := client.command(t, "PASS secret"); got != "-ERR TLS required before authentication" {
		t.Fatalf("PASS response = %q", got)
	}
	if len(service.authArgs) != 0 {
		t.Fatal("authentication service was called before TLS")
	}
}

// TestSTLSResetsPreTLSStateAndSupportsTOP verifies RFC 2595 STLS upgrade and POP3 TOP command handling.
func TestSTLSResetsPreTLSStateAndSupportsTOP(t *testing.T) {
	certServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverTLS := certServer.TLS.Clone()
	serverTLS.NextProtos = nil
	roots := x509.NewCertPool()
	roots.AddCert(certServer.Certificate())
	certServer.Close()

	service := &testService{}
	matcher := &testMatcher{subscription: &registry.Subscription{
		AuthURL:    "https://auth.test",
		MailboxURL: "https://mailbox.test",
	}}
	server := NewServer(matcher, service, Config{TLSConfig: serverTLS})

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.Serve(listener)
	}()

	rawConn, err := net.Dial("tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	client := &pipeClient{conn: rawConn, reader: bufio.NewReader(rawConn)}
	if greeting := client.readLine(t); !strings.HasPrefix(greeting, "+OK") {
		t.Fatalf("greeting = %q", greeting)
	}

	// Pre-TLS USER state must be discarded after STLS negotiation (RFC 2595 §4).
	if got := client.command(t, "USER pre-tls@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("pre-TLS USER = %q", got)
	}
	if got := client.command(t, "STLS"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("STLS = %q", got)
	}

	tlsConn := tls.Client(rawConn, &tls.Config{
		RootCAs:    roots,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("STLS handshake failed: %v", err)
	}
	tlsClient := &pipeClient{conn: tlsConn, reader: bufio.NewReader(tlsConn)}

	if got := tlsClient.command(t, "PASS secret"); got != "-ERR send USER first" {
		t.Fatalf("PASS without post-STLS USER = %q, want -ERR send USER first", got)
	}
	if got := tlsClient.command(t, "USER user@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("post-STLS USER = %q", got)
	}
	if got := tlsClient.command(t, "PASS secret"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("post-STLS PASS = %q", got)
	}
	if got := tlsClient.command(t, "TOP 1 1"); got != "+OK top of message follows" {
		t.Fatalf("TOP 1 1 = %q", got)
	}
	if got := tlsClient.readLine(t); got != "..hello" {
		t.Fatalf("TOP first line = %q, want ..hello", got)
	}
	if got := tlsClient.readLine(t); got != "body" {
		t.Fatalf("TOP second line = %q, want body", got)
	}
	if got := tlsClient.readLine(t); got != "." {
		t.Fatalf("TOP terminator = %q, want .", got)
	}
	if got := tlsClient.command(t, "TOP 99 1"); got != "-ERR no such message" {
		t.Fatalf("TOP 99 1 = %q, want -ERR no such message", got)
	}
	if got := tlsClient.command(t, "QUIT"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("QUIT = %q", got)
	}

	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve() error after Close = %v", err)
	}
}

// TestProtocolLogsRecordCommandsAndResponsesWithoutLeakingPasswords verifies POP3 command logging and redaction.
func TestProtocolLogsRecordCommandsAndResponsesWithoutLeakingPasswords(t *testing.T) {
	var logBuf bytes.Buffer
	originalWriter := log.Writer()
	log.SetOutput(&logBuf)
	t.Cleanup(func() { log.SetOutput(originalWriter) })

	service := &testService{}
	server, _ := testServer(service)
	client := newPipeClient(t, server)
	defer client.conn.Close()

	if got := client.command(t, "USER user@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("USER = %q", got)
	}
	if got := client.command(t, "PASS top-secret-pop3-pass"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("PASS = %q", got)
	}
	if got := client.command(t, "STAT"); got != "+OK 2 30" {
		t.Fatalf("STAT = %q", got)
	}
	if got := client.command(t, "RETR 1"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("RETR = %q", got)
	}
	for client.readLine(t) != "." {
	}
	_ = client.command(t, "QUIT")

	logs := logBuf.String()
	for _, expected := range []string{
		"C: USER user@example.test -> S: +OK user accepted",
		"C: PASS [REDACTED] -> S: +OK authentication successful",
		"C: STAT -> S: +OK 2 30",
		"C: RETR 1 -> S: +OK 15 octets",
		"C: QUIT -> S: +OK goodbye",
	} {
		if !strings.Contains(logs, expected) {
			t.Errorf("POP3 logs missing %q:\n%s", expected, logs)
		}
	}
	if strings.Contains(logs, "top-secret-pop3-pass") || strings.Contains(logs, ".hello") {
		t.Fatalf("POP3 logs leaked credentials or message body:\n%s", logs)
	}
}
