package pop3

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pertinent23/franckduval.com.mail-gateway/internal/registry"
)

const (
	// Protocol is the backend protocol name for POP3 operations.
	Protocol = "pop3"
	// DefaultMaxLine is the maximum accepted length of a POP3 command line.
	DefaultMaxLine = 512
	defaultTimeout = 5 * time.Minute
)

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
	return &Server{matcher: matcher, service: service, config: config}
}

// Serve accepts connections until the listener returns a non-temporary error.
// A TLS listener can be passed directly for implicit TLS.
func (s *Server) Serve(listener net.Listener) error {
	var delay time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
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
		go s.serveConn(conn)
	}
}

// serveConn initializes and runs the POP3 session for one accepted connection.
func (s *Server) serveConn(conn net.Conn) {
	defer conn.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	session := session{
		server:    s,
		conn:      conn,
		reader:    bufio.NewReader(conn),
		writer:    bufio.NewWriter(conn),
		ctx:       ctx,
		tlsActive: isTLS(conn),
	}
	if _, err := fmt.Fprint(session.writer, "+OK POP3 server ready\r\n"); err != nil {
		return
	}
	if session.writer.Flush() != nil {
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
				if s.reply("-ERR command line too long\r\n") != nil {
					return
				}
				continue
			}
			return
		}
		command, argument := splitCommand(line)
		if command == "" {
			if s.reply("-ERR empty command\r\n") != nil {
				return
			}
			continue
		}
		done, err := s.handle(command, argument)
		if err != nil || done {
			return
		}
	}
}

// errLineTooLong identifies a POP3 command line that exceeds the configured limit.
var errLineTooLong = errors.New("POP3 command line too long")

// readLine reads one bounded command line and refreshes the idle deadline.
func (s *session) readLine() (string, error) {
	if err := s.conn.SetReadDeadline(time.Now().Add(s.server.config.IdleTimeout)); err != nil {
		return "", err
	}
	var line []byte
	overlong := false
	for {
		b, err := s.reader.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			if overlong {
				return "", errLineTooLong
			}
			return strings.TrimSuffix(string(line), "\r"), nil
		}
		if len(line) >= s.server.config.MaxLineSize {
			overlong = true
		} else if !overlong {
			line = append(line, b)
		}
	}
}

// splitCommand separates a command token from its optional argument.
func splitCommand(line string) (string, string) {
	line = strings.TrimLeft(line, " \t")
	if line == "" {
		return "", ""
	}
	if index := strings.IndexAny(line, " \t"); index >= 0 {
		return strings.ToUpper(line[:index]), strings.TrimLeft(line[index:], " \t")
	}
	return strings.ToUpper(line), ""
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
		if argument == "" {
			return false, s.reply("-ERR email address required\r\n")
		}
		sub, err := s.server.matcher.Match(argument)
		if err != nil || sub == nil {
			s.user, s.sub = "", nil
			return false, s.reply("-ERR no matching account\r\n")
		}
		s.user, s.sub = argument, sub
		return false, s.reply("+OK user accepted\r\n")
	case "PASS":
		if s.auth {
			return false, s.reply("-ERR already authenticated\r\n")
		}
		if s.server.config.TLSConfig != nil && !s.tlsActive {
			return false, s.reply("-ERR TLS required before authentication\r\n")
		}
		if s.user == "" || s.sub == nil {
			return false, s.reply("-ERR send USER first\r\n")
		}
		if err := s.server.service.Authenticate(s.ctx, s.sub.AuthURL, Protocol, s.user, s.user, argument); err != nil {
			return false, s.reply("-ERR authentication failed\r\n")
		}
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
			return false, s.operationError()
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
		if result.Message.ID == 0 {
			return false, s.reply("-ERR no such message\r\n")
		}
		size := result.Message.Size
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
		if result.Message.ID == 0 {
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
		s.deleted[id] = result.Messages[0].Size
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

// startTLS upgrades the current connection before authentication.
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
	if err := s.reply("+OK begin TLS negotiation\r\n"); err != nil {
		return false, err
	}
	if err := s.conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return true, err
	}
	tlsConn := tls.Server(s.conn, s.server.config.TLSConfig)
	if err := tlsConn.HandshakeContext(s.ctx); err != nil {
		return true, err
	}
	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return true, err
	}
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	s.writer = bufio.NewWriter(tlsConn)
	s.tlsActive = true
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
		return s.reply(fmt.Sprintf("+OK %d %d\r\n", id, result.Messages[0].Size))
	}

	var result MessagesResponse
	if err := s.execute(operation, nil, &result); err != nil {
		return s.operationError()
	}
	var lines strings.Builder
	for _, message := range result.Messages {
		if s.isDeleted(message.ID) {
			continue
		}
		if uid {
			fmt.Fprintf(&lines, "%d %s\r\n", message.ID, safeUID(message.UID))
		} else {
			fmt.Fprintf(&lines, "%d %d\r\n", message.ID, message.Size)
		}
	}
	if err := s.reply("+OK\r\n"); err != nil {
		return err
	}
	return s.multiline([]byte(lines.String()))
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
	if s.sub == nil {
		return errors.New("no selected subscription")
	}
	return s.server.service.Execute(s.ctx, s.sub.MailboxURL, Protocol, s.user, operation, input, output)
}

// operationError writes the standard response for a failed mailbox operation.
func (s *session) operationError() error {
	return s.reply("-ERR mailbox operation failed\r\n")
}

// reply writes and flushes a single-line POP3 response.
func (s *session) reply(response string) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.server.config.WriteTimeout)); err != nil {
		return err
	}
	if _, err := io.WriteString(s.writer, response); err != nil {
		return err
	}
	return s.writer.Flush()
}

// replyAndMultiline writes a response followed by one dot-stuffed message.
func (s *session) replyAndMultiline(response string, message []byte) error {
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

// multiline writes a dot-terminated block and flushes it to the client.
func (s *session) multiline(data []byte) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.server.config.WriteTimeout)); err != nil {
		return err
	}
	if err := writeDotStuffed(s.writer, data); err != nil {
		return err
	}
	return s.writer.Flush()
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
