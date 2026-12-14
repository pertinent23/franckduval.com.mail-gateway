package pop3

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

const (
	// Protocol is the backend protocol name for POP3 operations.
	Protocol = "pop3"
	// DefaultMaxLine is the maximum accepted length of a POP3 command line.
	DefaultMaxLine = 512
	defaultTimeout = 5 * time.Minute
	tlsTimeout     = 15 * time.Second
)

var pop3SessionSeq atomic.Uint64

// nextPOP3SessionID returns a monotonically increasing identifier for POP3 connections.
func nextPOP3SessionID() uint64 {
	return pop3SessionSeq.Add(1)
}

// Matcher finds the subscription responsible for a POP3 email address.
type Matcher interface {
	Match(email string) (*registry.Subscription, error)
}

// Service implements the gateway's HTTP-facing authentication and mailbox
// operations. The POP3 server itself does not retain message contents.
type Service interface {
	Authenticate(ctx context.Context, endpoint, protocol, email, username, password string) error
	Execute(ctx context.Context, endpoint, protocol, email, operation string, input, output any) error
}

// NewServer creates a POP3 server and fills non-positive configuration values with defaults.
func NewServer(matcher Matcher, service Service, configs ...Config) *Server {
	config := Config{MaxLineSize: DefaultMaxLine}
	if len(configs) > 0 {
		config = configs[0]
	}
	if config.MaxLineSize <= 0 {
		config.MaxLineSize = DefaultMaxLine
	}
	if config.IdleTimeout <= 0 {
		config.IdleTimeout = defaultTimeout
	}
	if config.WriteTimeout <= 0 {
		config.WriteTimeout = defaultTimeout
	}
	if config.TLSConfig != nil {
		config.TLSConfig = config.TLSConfig.Clone()
	}
	return &Server{
		matcher:   matcher,
		service:   service,
		config:    config,
		listeners: make(map[net.Listener]struct{}),
		conns:     make(map[net.Conn]context.CancelFunc),
	}
}

// Serve accepts connections until the listener returns a non-temporary error.
// A TLS listener can be passed directly for implicit TLS.
func (s *Server) Serve(listener net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.listeners == nil {
		s.listeners = make(map[net.Listener]struct{})
	}
	s.listeners[listener] = struct{}{}
	s.wg.Add(1)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.listeners, listener)
		s.mu.Unlock()
		s.wg.Done()
	}()

	var delay time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if s.isClosed() && errors.Is(err, net.ErrClosed) {
				return nil
			}
			var temporary interface{ Temporary() bool }
			if errors.As(err, &temporary) && temporary.Temporary() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else {
					delay *= 2
				}
				if delay > time.Second {
					delay = time.Second
				}
				time.Sleep(delay)
				continue
			}
			return err
		}
		delay = 0
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return nil
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.serveConn(conn)
		}()
	}
}

// Shutdown stops accepting new POP3 connections and waits for active sessions
// (including in-flight QUIT deletion commits) to complete until ctx expires.
func (s *Server) Shutdown(ctx context.Context) error {
	var closeErr error
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for ln := range s.listeners {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) && closeErr == nil {
				closeErr = err
			}
		}
	}
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.wg.Wait()
	}()

	select {
	case <-done:
		return closeErr
	case <-ctx.Done():
		s.closeActiveConns()
		return ctx.Err()
	}
}

// Close immediately closes all POP3 listeners and active client connections.
func (s *Server) Close() error {
	var closeErr error
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for ln := range s.listeners {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) && closeErr == nil {
				closeErr = err
			}
		}
	}
	s.mu.Unlock()
	s.closeActiveConns()
	return closeErr
}

// isClosed reports whether Shutdown or Close has been called on the server.
func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// closeActiveConns cancels and closes all currently tracked POP3 sessions.
func (s *Server) closeActiveConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn, cancel := range s.conns {
		cancel()
		_ = conn.Close()
	}
}

// trackConn registers an active connection and returns its cleanup callback.
func (s *Server) trackConn(conn net.Conn, cancel context.CancelFunc) func() {
	s.mu.Lock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]context.CancelFunc)
	}
	s.conns[conn] = cancel
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}
}

// serveConn initializes and runs the POP3 session for one accepted connection.
func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	untrack := s.trackConn(conn, cancel)
	defer untrack()

	if tlsConn, ok := conn.(*tls.Conn); ok {
		if err := conn.SetDeadline(time.Now().Add(tlsTimeout)); err != nil {
			return
		}
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return
		}
		if err := conn.SetDeadline(time.Time{}); err != nil {
			return
		}
	}

	var remoteAddr, localAddr string
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}
	if conn.LocalAddr() != nil {
		localAddr = conn.LocalAddr().String()
	}

	session := session{
		id:         nextPOP3SessionID(),
		remoteAddr: remoteAddr,
		localAddr:  localAddr,
		server:     s,
		conn:       conn,
		reader:     bufio.NewReader(conn),
		writer:     bufio.NewWriter(conn),
		ctx:        ctx,
		tlsActive:  isTLS(conn),
	}
	session.logf("connected (local=%q tls=%t)", localAddr, session.tlsActive)
	defer func() {
		session.logf("disconnected (user=%q)", session.user)
	}()
	if err := session.reply("+OK POP3 server ready\r\n"); err != nil {
		return
	}
	session.run()
}

// isTLS reports whether a connection is already wrapped in implicit TLS.
func isTLS(conn net.Conn) bool {
	_, ok := conn.(*tls.Conn)
	return ok
}

// run reads commands and dispatches each one until the session ends.
func (s *session) run() {
	for {
		line, err := s.readLine()
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				s.lastCmd = "[overlong line]"
				if s.reply("-ERR command line too long\r\n") != nil {
					return
				}
				continue
			}
			if errors.Is(err, errLineTooLongFatal) {
				s.lastCmd = "[overlong line]"
				_ = s.reply("-ERR command line too long\r\n")
				return
			}
			return
		}
		command, argument := splitCommand(line)
		if command == "" {
			s.lastCmd = "[empty]"
			if s.reply("-ERR empty command\r\n") != nil {
				return
			}
			continue
		}
		s.lastCmd = formatPOP3Command(command, argument)
		done, err := s.handle(command, argument)
		if err != nil || done {
			return
		}
	}
}

var (
	// errLineTooLong identifies a recoverable overlong POP3 command line.
	errLineTooLong = errors.New("POP3 command line too long")
	// errLineTooLongFatal terminates connections streaming unbounded data without CRLF.
	errLineTooLongFatal = errors.New("POP3 command line exceeded hard limit")
)

// readLine reads one bounded command line and refreshes the idle deadline.
func (s *session) readLine() (string, error) {
	if err := s.conn.SetReadDeadline(time.Now().Add(s.server.config.IdleTimeout)); err != nil {
		return "", err
	}
	maxDiscard := s.server.config.MaxLineSize * 8
	if maxDiscard < 4096 {
		maxDiscard = 4096
	}
	var line []byte
	readCount := 0
	overlong := false
	for {
		b, err := s.reader.ReadByte()
		if err != nil {
			return "", err
		}
		readCount++
		if b == '\n' {
			if overlong {
				return "", errLineTooLong
			}
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		if readCount > maxDiscard {
			return "", errLineTooLongFatal
		}
		if len(line) >= s.server.config.MaxLineSize {
			overlong = true
		} else if !overlong {
			line = append(line, b)
		}
	}
}

// splitCommand separates a command token from its optional argument, preserving
// leading spaces in PASS passwords after the single RFC 1939 separator space.
func splitCommand(line string) (string, string) {
	trimmed := strings.TrimLeft(line, " \t")
	if trimmed == "" {
		return "", ""
	}
	if index := strings.IndexAny(trimmed, " \t"); index >= 0 {
		command := strings.ToUpper(trimmed[:index])
		if command == "PASS" {
			return command, trimmed[index+1:]
		}
		return command, strings.TrimLeft(trimmed[index:], " \t")
	}
	return strings.ToUpper(trimmed), ""
}

// handle validates a command, performs its mailbox operation, and writes its response.
func (s *session) handle(command, argument string) (bool, error) {
	switch command {
	case "CAPA":
		if argument != "" {
			return false, s.reply("-ERR CAPA takes no arguments\r\n")
		}
		capabilities := "USER\r\nUIDL\r\nTOP\r\nRESP-CODES\r\n"
		if s.server.config.TLSConfig != nil && !s.tlsActive {
			capabilities += "STLS\r\n"
		}
		return false, s.replyAndMultiline("+OK Capability list follows\r\n", []byte(capabilities))
	case "STLS":
		return s.startTLS(argument)
	case "USER":
		if s.auth {
			return false, s.reply("-ERR already authenticated\r\n")
		}
		argument = strings.TrimSpace(argument)
		if argument == "" {
			return false, s.reply("-ERR email address required\r\n")
		}
		// Defer subscription lookup until PASS so unauthenticated clients cannot enumerate accounts.
		s.user = argument
		s.sub = nil
		return false, s.reply("+OK user accepted\r\n")
	case "PASS":
		if s.auth {
			return false, s.reply("-ERR already authenticated\r\n")
		}
		if s.server.config.TLSConfig != nil && !s.tlsActive {
			return false, s.reply("-ERR TLS required before authentication\r\n")
		}
		if s.user == "" {
			return false, s.reply("-ERR send USER first\r\n")
		}
		sub, err := s.server.matcher.Match(s.user)
		if err != nil || sub == nil || sub.AuthURL == "" {
			s.user, s.sub = "", nil
			return false, s.reply("-ERR authentication failed\r\n")
		}
		if err := s.server.service.Authenticate(s.ctx, sub.AuthURL, Protocol, s.user, s.user, argument); err != nil {
			s.user, s.sub = "", nil
			return false, s.reply("-ERR authentication failed\r\n")
		}
		s.sub = sub
		s.auth = true
		s.deleted = make(map[int]int64)
		return false, s.reply("+OK authentication successful\r\n")
	case "QUIT":
		if argument != "" {
			return false, s.reply("-ERR QUIT takes no arguments\r\n")
		}
		if !s.auth {
			return true, s.reply("+OK goodbye\r\n")
		}
		ids := make([]int, 0, len(s.deleted))
		for id := range s.deleted {
			ids = append(ids, id)
		}
		sort.Ints(ids)
		if err := s.execute("QUIT", QuitInput{DeletedIDs: ids}, nil); err != nil {
			// RFC 1939 §6: QUIT in TRANSACTION state enters UPDATE state and always closes the session.
			return true, s.operationError()
		}
		return true, s.reply("+OK goodbye\r\n")
	}

	if !s.auth {
		return false, s.reply("-ERR authenticate first\r\n")
	}
	switch command {
	case "STAT":
		if argument != "" {
			return false, s.reply("-ERR STAT takes no arguments\r\n")
		}
		var result StatResponse
		if err := s.execute("STAT", nil, &result); err != nil {
			return false, s.operationError()
		}
		count := result.Count - len(s.deleted)
		size := result.Size
		for _, deletedSize := range s.deleted {
			size -= deletedSize
		}
		if count < 0 {
			count = 0
		}
		if size < 0 {
			size = 0
		}
		return false, s.reply(fmt.Sprintf("+OK %d %d\r\n", count, size))
	case "LIST":
		return false, s.list(argument, false)
	case "UIDL":
		return false, s.list(argument, true)
	case "RETR":
		id, err := parseID(argument)
		if err != nil {
			return false, s.reply("-ERR message number required\r\n")
		}
		if s.isDeleted(id) {
			return false, s.reply("-ERR message is marked for deletion\r\n")
		}
		var result MessageResponse
		if err := s.execute("RETR", MessageIDInput{ID: id}, &result); err != nil {
			return false, s.operationError()
		}
		if result.Message.ID != id {
			return false, s.reply("-ERR no such message\r\n")
		}
		size := result.Message.Size
		if size <= 0 && len(result.Message.Raw) > 0 {
			size = int64(len(result.Message.Raw))
		}
		if size < 0 {
			size = 0
		}
		return false, s.replyAndMultiline(fmt.Sprintf("+OK %d octets\r\n", size), result.Message.Raw)
	case "TOP":
		fields := strings.Fields(argument)
		if len(fields) != 2 {
			return false, s.reply("-ERR TOP requires a message number and line count\r\n")
		}
		id, errID := parseID(fields[0])
		lines, errLines := strconv.Atoi(fields[1])
		if errID != nil || errLines != nil || lines < 0 {
			return false, s.reply("-ERR invalid TOP arguments\r\n")
		}
		if s.isDeleted(id) {
			return false, s.reply("-ERR message is marked for deletion\r\n")
		}
		var result MessageResponse
		if err := s.execute("TOP", TopInput{ID: id, Lines: lines}, &result); err != nil {
			return false, s.operationError()
		}
		if result.Message.ID != id {
			return false, s.reply("-ERR no such message\r\n")
		}
		return false, s.replyAndMultiline("+OK top of message follows\r\n", result.Message.Raw)
	case "DELE":
		id, err := parseID(argument)
		if err != nil {
			return false, s.reply("-ERR message number required\r\n")
		}
		if s.isDeleted(id) {
			return false, s.reply("-ERR message already marked for deletion\r\n")
		}
		var result MessagesResponse
		if err := s.execute("LIST", MessageIDInput{ID: id}, &result); err != nil {
			return false, s.operationError()
		}
		if len(result.Messages) == 0 || result.Messages[0].ID != id {
			return false, s.reply("-ERR no such message\r\n")
		}
		deletedSize := result.Messages[0].Size
		if deletedSize < 0 {
			deletedSize = 0
		}
		s.deleted[id] = deletedSize
		return false, s.reply("+OK message marked for deletion\r\n")
	case "RSET":
		if argument != "" {
			return false, s.reply("-ERR RSET takes no arguments\r\n")
		}
		if err := s.execute("RSET", nil, nil); err != nil {
			return false, s.operationError()
		}
		s.deleted = make(map[int]int64)
		return false, s.reply("+OK deletion marks cleared\r\n")
	case "NOOP":
		if argument != "" {
			return false, s.reply("-ERR NOOP takes no arguments\r\n")
		}
		if err := s.execute("NOOP", nil, nil); err != nil {
			return false, s.operationError()
		}
		return false, s.reply("+OK\r\n")
	default:
		return false, s.reply("-ERR unsupported command\r\n")
	}
}

// startTLS upgrades the current connection before authentication and resets pre-TLS session state.
func (s *session) startTLS(argument string) (bool, error) {
	if argument != "" {
		return false, s.reply("-ERR STLS takes no arguments\r\n")
	}
	if s.auth {
		return false, s.reply("-ERR STLS is not allowed after authentication\r\n")
	}
	if s.tlsActive || s.server.config.TLSConfig == nil {
		return false, s.reply("-ERR TLS unavailable\r\n")
	}
	if s.reader.Buffered() > 0 {
		return true, s.reply("-ERR command pipelining is not allowed during STLS\r\n")
	}
	if err := s.reply("+OK begin TLS negotiation\r\n"); err != nil {
		return false, err
	}
	if err := s.conn.SetDeadline(time.Now().Add(tlsTimeout)); err != nil {
		return true, err
	}
	tlsConn := tls.Server(s.conn, s.server.config.TLSConfig)
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		return true, err
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return true, err
	}
	// RFC 2595 §4: discard any session state gathered prior to TLS negotiation.
	s.user = ""
	s.sub = nil
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	s.writer = bufio.NewWriter(tlsConn)
	s.tlsActive = true
	s.logf("STLS handshake completed")
	return false, nil
}

// list sends the response for LIST or UIDL, optionally for one message only.
func (s *session) list(argument string, uid bool) error {
	operation := "LIST"
	if uid {
		operation = "UIDL"
	}
	if argument != "" {
		id, err := parseID(argument)
		if err != nil {
			return s.reply("-ERR invalid message number\r\n")
		}
		if s.isDeleted(id) {
			return s.reply("-ERR message is marked for deletion\r\n")
		}
		var result MessagesResponse
		if err := s.execute(operation, MessageIDInput{ID: id}, &result); err != nil {
			return s.operationError()
		}
		if len(result.Messages) == 0 || result.Messages[0].ID != id {
			return s.reply("-ERR no such message\r\n")
		}
		if uid {
			return s.reply(fmt.Sprintf("+OK %d %s\r\n", id, safeUID(result.Messages[0].UID)))
		}
		size := result.Messages[0].Size
		if size < 0 {
			size = 0
		}
		return s.reply(fmt.Sprintf("+OK %d %d\r\n", id, size))
	}

	var result MessagesResponse
	if err := s.execute(operation, nil, &result); err != nil {
		return s.operationError()
	}
	var lines strings.Builder
	for _, message := range result.Messages {
		if message.ID < 1 || s.isDeleted(message.ID) {
			continue
		}
		if uid {
			fmt.Fprintf(&lines, "%d %s\r\n", message.ID, safeUID(message.UID))
		} else {
			size := message.Size
			if size < 0 {
				size = 0
			}
			fmt.Fprintf(&lines, "%d %d\r\n", message.ID, size)
		}
	}
	return s.replyAndMultiline("+OK\r\n", []byte(lines.String()))
}

// safeUID replaces invalid POP3 unique identifiers with the protocol-safe placeholder.
func safeUID(uid string) string {
	if uid == "" || strings.ContainsAny(uid, " \t\r\n\x00") {
		return "-"
	}
	return uid
}

// parseID validates a positive decimal POP3 message number.
func parseID(value string) (int, error) {
	if strings.TrimSpace(value) != value || value == "" {
		return 0, errors.New("invalid message number")
	}
	id, err := strconv.Atoi(value)
	if err != nil || id < 1 {
		return 0, errors.New("invalid message number")
	}
	return id, nil
}

// isDeleted reports whether this session has marked the message for deletion.
func (s *session) isDeleted(id int) bool {
	_, ok := s.deleted[id]
	return ok
}

// execute delegates a POP3 mailbox operation to the matched subscriber.
func (s *session) execute(operation string, input, output any) error {
	if s.sub == nil || s.sub.MailboxURL == "" {
		return errors.New("no selected subscription")
	}
	return s.server.service.Execute(s.ctx, s.sub.MailboxURL, Protocol, s.user, operation, input, output)
}

// operationError writes the standard response for a failed mailbox operation.
func (s *session) operationError() error {
	return s.reply("-ERR mailbox operation failed\r\n")
}

// reply writes, flushes, and logs a single-line POP3 response.
func (s *session) reply(response string) error {
	s.logExchange(strings.TrimRight(response, "\r\n"))
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.server.config.WriteTimeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(s.writer, response); err != nil {
		return err
	}
	return s.writer.Flush()
}

// replyAndMultiline writes a response followed by one dot-stuffed block and logs a summary.
func (s *session) replyAndMultiline(response string, message []byte) error {
	s.logExchange(fmt.Sprintf("%s (%d bytes multiline)", strings.TrimRight(response, "\r\n"), len(message)))
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.server.config.WriteTimeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(s.writer, response); err != nil {
		return err
	}
	if err := writeDotStuffed(s.writer, message); err != nil {
		return err
	}
	return s.writer.Flush()
}

// prefix builds the structured session log prefix for POP3 entries.
func (s *session) prefix() string {
	switch {
	case s.id > 0 && s.remoteAddr != "":
		return fmt.Sprintf("[POP3 #%d %s]", s.id, s.remoteAddr)
	case s.id > 0:
		return fmt.Sprintf("[POP3 #%d]", s.id)
	default:
		return "[POP3]"
	}
}

// logf writes one POP3 session log line.
func (s *session) logf(format string, args ...any) {
	log.Printf(s.prefix()+" "+format, args...)
}

// logExchange pairs the most recent client command with the server response in one log entry.
func (s *session) logExchange(serverReply string) {
	if s.lastCmd != "" {
		cmd := s.lastCmd
		s.lastCmd = ""
		s.logf("C: %s -> S: %s", cmd, serverReply)
		return
	}
	s.logf("S: %s", serverReply)
}

// formatPOP3Command formats a client command for logs while redacting PASS secrets.
func formatPOP3Command(command, argument string) string {
	if command == "PASS" {
		return "PASS [REDACTED]"
	}
	if argument == "" {
		return command
	}
	return command + " " + argument
}

// writeDotStuffed writes each message line with POP3 dot-stuffing applied.
func writeDotStuffed(writer *bufio.Writer, data []byte) error {
	start := 0
	for index, value := range data {
		if value != '\n' {
			continue
		}
		line := data[start:index]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if err := writePOP3Line(writer, line); err != nil {
			return err
		}
		start = index + 1
	}
	if start < len(data) {
		if err := writePOP3Line(writer, data[start:]); err != nil {
			return err
		}
	}
	_, err := writer.WriteString(".\r\n")
	return err
}

// writePOP3Line prefixes a leading dot and writes a line with CRLF.
func writePOP3Line(writer *bufio.Writer, line []byte) error {
	if len(line) > 0 && line[0] == '.' {
		if err := writer.WriteByte('.'); err != nil {
			return err
		}
	}
	if _, err := writer.Write(line); err != nil {
		return err
	}
	_, err := writer.WriteString("\r\n")
	return err
}
