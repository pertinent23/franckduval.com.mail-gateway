package pop3

import (
	"bufio"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

// pipeClient drives a POP3 session through an in-memory network connection.
type pipeClient struct {
	conn   net.Conn
	reader *bufio.Reader
}

// newPipeClient starts a POP3 session and validates its initial greeting.
func newPipeClient(t *testing.T, server *Server) *pipeClient {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	go server.serveConn(serverConn)
	client := &pipeClient{conn: clientConn, reader: bufio.NewReader(clientConn)}
	if got := client.readLine(t); got != "+OK POP3 server ready" {
		t.Fatalf("greeting = %q", got)
	}
	return client
}

// command writes one POP3 command and reads its first response line.
func (client *pipeClient) command(t *testing.T, command string) string {
	t.Helper()
	if _, err := io.WriteString(client.conn, command+"\r\n"); err != nil {
		t.Fatal(err)
	}
	return client.readLine(t)
}

// readLine reads one CRLF-terminated response line from the POP3 server.
func (client *pipeClient) readLine(t *testing.T) string {
	t.Helper()
	line, err := client.reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
}

// testServer assembles a POP3 server with a fixture subscription and service.
func testServer(service *testService) (*Server, *testMatcher) {
	matcher := &testMatcher{subscription: &registry.Subscription{
		AuthURL:    "https://auth.test",
		MailboxURL: "https://mailbox.test",
	}}
	return NewServer(matcher, service), matcher
}

// authenticate completes USER and PASS using the test subscriber account.
func authenticate(t *testing.T, client *pipeClient) {
	t.Helper()
	if got := client.command(t, "USER user@example.test"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("USER response = %q", got)
	}
	if got := client.command(t, "PASS secret with spaces"); !strings.HasPrefix(got, "+OK") {
		t.Fatalf("PASS response = %q", got)
	}
}
