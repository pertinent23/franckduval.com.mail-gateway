package pop3

import (
	"crypto/tls"
	"reflect"
	"strings"
	"testing"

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
