package observer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"time"
)

type pop3Session struct {
	connection net.Conn
	reader     *textproto.Reader
	writer     *bufio.Writer
	ctx        context.Context
	stopCancel func() bool
}

type pop3Message struct {
	Number int
	UIDL   string
	Size   uint32
}

type pop3Cursor struct {
	UIDL string `json:"uidl,omitempty"`
}

type pop3MessageID struct {
	UIDL string `json:"uidl"`
}

func (connector *NetworkConnector) dialPOP3(
	ctx context.Context,
	endpoint Endpoint,
	credentials Credentials,
) (*pop3Session, error) {
	if endpoint.Security != SecurityImplicitTLS && endpoint.Security != SecurityStartTLS {
		return nil, errors.New("unsupported POP3 TLS mode")
	}
	dialer := &net.Dialer{Timeout: connector.dialTimeout}
	address := net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to POP3 server: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = connection.Close()
	})
	if endpoint.Security == SecurityImplicitTLS {
		secure := tls.Client(connection, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: endpoint.Host,
		})
		if err := secure.HandshakeContext(ctx); err != nil {
			stopCancel()
			_ = connection.Close()
			return nil, fmt.Errorf("start POP3 TLS: %w", err)
		}
		connection = secure
	}
	session := newPOP3Session(ctx, connection)
	session.stopCancel = stopCancel
	if err := session.setDeadline(); err != nil {
		session.abort()
		return nil, err
	}
	greeting, err := session.readLine()
	if err != nil {
		session.abort()
		return nil, fmt.Errorf("read POP3 greeting: %w", err)
	}
	if !strings.HasPrefix(greeting, "+OK") {
		session.abort()
		return nil, fmt.Errorf("POP3 server rejected connection: %s", greeting)
	}
	if endpoint.Security == SecurityStartTLS {
		response, err := session.command("STLS")
		if err != nil {
			session.abort()
			return nil, fmt.Errorf("start POP3 TLS: %w", err)
		}
		if !strings.HasPrefix(response, "+OK") {
			session.abort()
			return nil, errors.New("POP3 server does not accept STLS")
		}
		secure := tls.Client(connection, &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: endpoint.Host,
		})
		if err := secure.HandshakeContext(ctx); err != nil {
			session.abort()
			return nil, fmt.Errorf("start POP3 TLS: %w", err)
		}
		connection = secure
		session = newPOP3Session(ctx, connection)
		session.stopCancel = stopCancel
	}
	if err := session.authenticate(credentials); err != nil {
		session.close()
		return nil, err
	}
	return session, nil
}

func newPOP3Session(ctx context.Context, connection net.Conn) *pop3Session {
	return &pop3Session{
		connection: connection,
		reader:     textproto.NewReader(bufio.NewReader(connection)),
		writer:     bufio.NewWriter(connection),
		ctx:        ctx,
	}
}

func (session *pop3Session) readLine() (string, error) {
	return session.reader.ReadLine()
}

func (session *pop3Session) command(command string) (string, error) {
	if strings.ContainsAny(command, "\r\n\x00") {
		return "", errors.New("invalid POP3 command")
	}
	if err := session.setDeadline(); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(session.writer, "%s\r\n", command); err != nil {
		return "", fmt.Errorf("write POP3 command: %w", err)
	}
	if err := session.writer.Flush(); err != nil {
		return "", fmt.Errorf("flush POP3 command: %w", err)
	}
	response, err := session.readLine()
	if err != nil {
		return "", fmt.Errorf("read POP3 response: %w", err)
	}
	if strings.HasPrefix(response, "-ERR") {
		return response, errors.New(strings.TrimSpace(strings.TrimPrefix(response, "-ERR")))
	}
	if !strings.HasPrefix(response, "+OK") {
		return response, fmt.Errorf("unexpected POP3 response %q", response)
	}
	return response, nil
}

func (session *pop3Session) authenticate(credentials Credentials) error {
	if credentials.AccessToken != "" {
		plain := "user=" + credentials.Username + "\x01auth=Bearer " + credentials.AccessToken + "\x01\x01"
		response, err := session.xoauth2(base64.StdEncoding.EncodeToString([]byte(plain)))
		if err != nil {
			if isAuthenticationError(err) {
				return fmt.Errorf("%w: %v", ErrCredentialsRejected, err)
			}
			return fmt.Errorf("authenticate to POP3 server: %w", err)
		}
		if !strings.HasPrefix(response, "+OK") {
			return ErrCredentialsRejected
		}
		return nil
	}
	if _, err := session.command("USER " + credentials.Username); err != nil {
		if isAuthenticationError(err) {
			return fmt.Errorf("%w: %v", ErrCredentialsRejected, err)
		}
		return fmt.Errorf("authenticate to POP3 server: %w", err)
	}
	if _, err := session.command("PASS " + credentials.Password); err != nil {
		if isAuthenticationError(err) {
			return fmt.Errorf("%w: %v", ErrCredentialsRejected, err)
		}
		return fmt.Errorf("authenticate to POP3 server: %w", err)
	}
	return nil
}

func (session *pop3Session) xoauth2(initialResponse string) (string, error) {
	if err := session.setDeadline(); err != nil {
		return "", err
	}
	if _, err := fmt.Fprintf(session.writer, "AUTH XOAUTH2 %s\r\n", initialResponse); err != nil {
		return "", fmt.Errorf("write POP3 XOAUTH2 command: %w", err)
	}
	if err := session.writer.Flush(); err != nil {
		return "", fmt.Errorf("flush POP3 XOAUTH2 command: %w", err)
	}
	response, err := session.readLine()
	if err != nil {
		return "", fmt.Errorf("read POP3 XOAUTH2 response: %w", err)
	}
	if strings.HasPrefix(response, "+OK") {
		return response, nil
	}
	if strings.HasPrefix(response, "+") {
		if _, err := fmt.Fprint(session.writer, "\r\n"); err != nil {
			return "", fmt.Errorf("write POP3 XOAUTH2 challenge response: %w", err)
		}
		if err := session.writer.Flush(); err != nil {
			return "", fmt.Errorf("flush POP3 XOAUTH2 challenge response: %w", err)
		}
		response, err = session.readLine()
		if err != nil {
			return "", fmt.Errorf("read POP3 XOAUTH2 challenge result: %w", err)
		}
		if strings.HasPrefix(response, "+OK") {
			return response, nil
		}
	}
	if strings.HasPrefix(response, "-ERR") {
		return response, errors.New(strings.TrimSpace(strings.TrimPrefix(response, "-ERR")))
	}
	return response, fmt.Errorf("unexpected POP3 XOAUTH2 response %q", response)
}

func (session *pop3Session) multiline(command string) ([]byte, error) {
	if _, err := session.command(command); err != nil {
		return nil, err
	}
	if err := session.setDeadline(); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(session.reader.DotReader())
	if err != nil {
		return nil, fmt.Errorf("read POP3 response data: %w", err)
	}
	return body, nil
}

func (session *pop3Session) setDeadline() error {
	if deadline, ok := session.ctx.Deadline(); ok {
		return session.connection.SetDeadline(deadline)
	}
	return session.connection.SetDeadline(time.Now().Add(30 * time.Second))
}

func (session *pop3Session) stat() (int, uint32, error) {
	response, err := session.command("STAT")
	if err != nil {
		return 0, 0, fmt.Errorf("get POP3 mailbox status: %w", err)
	}
	fields := strings.Fields(strings.TrimPrefix(response, "+OK"))
	if len(fields) < 2 {
		return 0, 0, errors.New("invalid POP3 STAT response")
	}
	count, err := strconv.Atoi(fields[0])
	if err != nil || count < 0 {
		return 0, 0, errors.New("invalid message count in POP3 STAT response")
	}
	size, err := strconv.ParseUint(fields[1], 10, 32)
	if err != nil {
		return 0, 0, errors.New("invalid mailbox size in POP3 STAT response")
	}
	return count, uint32(size), nil
}

func (session *pop3Session) uidls() ([]pop3Message, error) {
	data, err := session.multiline("UIDL")
	if err != nil {
		return nil, fmt.Errorf("list POP3 message IDs: %w", err)
	}
	messages := make([]pop3Message, 0)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\r\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		number, err := strconv.Atoi(fields[0])
		if err != nil || number <= 0 {
			continue
		}
		messages = append(messages, pop3Message{Number: number, UIDL: fields[1]})
	}
	return messages, nil
}

func (session *pop3Session) sizes() (map[int]uint32, error) {
	data, err := session.multiline("LIST")
	if err != nil {
		return nil, fmt.Errorf("list POP3 message sizes: %w", err)
	}
	result := make(map[int]uint32)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\r\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		number, numberErr := strconv.Atoi(fields[0])
		size, sizeErr := strconv.ParseUint(fields[1], 10, 32)
		if numberErr == nil && sizeErr == nil && number > 0 {
			result[number] = uint32(size)
		}
	}
	return result, nil
}

func (session *pop3Session) summary(message pop3Message) (MessageSummary, error) {
	data, err := session.multiline(fmt.Sprintf("TOP %d 0", message.Number))
	if err != nil {
		if isUnsupportedPOP3Command(err) {
			return MessageSummary{
				ID:      encodePOP3MessageID(message.UIDL),
				Mailbox: "INBOX",
				Size:    int64(message.Size),
			}, nil
		}
		return MessageSummary{}, fmt.Errorf("read POP3 message headers: %w", err)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(string(data)))
	if err != nil {
		return MessageSummary{}, fmt.Errorf("parse POP3 message headers: %w", err)
	}
	date, _ := mail.ParseDate(parsed.Header.Get("Date"))
	from, _ := mail.ParseAddressList(parsed.Header.Get("From"))
	to, _ := mail.ParseAddressList(parsed.Header.Get("To"))
	summary := MessageSummary{
		ID:             encodePOP3MessageID(message.UIDL),
		Mailbox:        "INBOX",
		From:           addressStrings(from),
		To:             addressStrings(to),
		Subject:        parsed.Header.Get("Subject"),
		InternalDate:   date,
		Size:           int64(message.Size),
		HasAttachments: strings.Contains(strings.ToLower(parsed.Header.Get("Content-Type")), "multipart/"),
	}
	return summary, nil
}

func (session *pop3Session) close() {
	if session == nil || session.connection == nil {
		return
	}
	_, _ = session.command("QUIT")
	if session.stopCancel != nil {
		session.stopCancel()
	}
	_ = session.connection.Close()
}

func (session *pop3Session) abort() {
	if session.stopCancel != nil {
		session.stopCancel()
	}
	_ = session.connection.Close()
}

func (connector *NetworkConnector) listPOP3(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	request OperationRequest,
) (OperationResult, error) {
	session, err := connector.dialPOP3(ctx, current.Mailbox, credentials)
	if err != nil {
		return OperationResult{}, err
	}
	defer session.close()
	messages, err := session.uidls()
	if err != nil {
		return OperationResult{}, err
	}
	sizes, err := session.sizes()
	if err != nil {
		return OperationResult{}, err
	}
	for index := range messages {
		messages[index].Size = sizes[messages[index].Number]
	}
	start := 0
	if request.Cursor != "" {
		cursor, err := decodePOP3Cursor(request.Cursor)
		if err != nil {
			return OperationResult{}, err
		}
		if cursor.UIDL != "" {
			found := false
			for index, message := range messages {
				if message.UIDL == cursor.UIDL {
					start = index + 1
					found = true
					break
				}
			}
			if !found {
				return OperationResult{}, errors.New("cursor message no longer exists; restart listing without a cursor")
			}
		}
	}
	limit := request.Limit
	if limit < 1 || limit > 100 {
		limit = 50
	}
	end := start + limit
	if end > len(messages) {
		end = len(messages)
	}
	result := OperationResult{Messages: make([]MessageSummary, 0, end-start)}
	for _, message := range messages[start:end] {
		summary, err := session.summary(message)
		if err != nil {
			return OperationResult{}, err
		}
		result.Messages = append(result.Messages, summary)
	}
	result.HasMore = end < len(messages)
	if end > start {
		result.NextCursor = encodePOP3Cursor(messages[end-1].UIDL)
	}
	return result, nil
}

func (connector *NetworkConnector) fetchPOP3(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	messageID string,
) ([]byte, error) {
	uidl, err := decodePOP3MessageID(messageID)
	if err != nil {
		return nil, err
	}
	session, err := connector.dialPOP3(ctx, current.Mailbox, credentials)
	if err != nil {
		return nil, err
	}
	defer session.close()
	messages, err := session.uidls()
	if err != nil {
		return nil, err
	}
	for _, message := range messages {
		if message.UIDL != uidl {
			continue
		}
		data, err := session.multiline(fmt.Sprintf("RETR %d", message.Number))
		if err != nil {
			return nil, fmt.Errorf("retrieve POP3 message: %w", err)
		}
		if len(data) > maxFetchedMessage {
			return nil, errors.New("message exceeds 64 MiB")
		}
		return data, nil
	}
	return nil, errors.New("message not found")
}

func (connector *NetworkConnector) watchPOP3(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	emit func(MailboxEvent) error,
	saveCursor func(string, FolderCursor) error,
	_ func(string) error,
) error {
	known := make(map[string]struct{})
	for _, uidl := range current.Cursors["INBOX"].UIDLs {
		known[uidl] = struct{}{}
	}
	initial := !current.Cursors["INBOX"].Initialized
	interval := time.Duration(current.PollIntervalSeconds) * time.Second
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		session, err := connector.dialPOP3(ctx, current.Mailbox, credentials)
		if err != nil {
			return err
		}
		messages, err := session.uidls()
		if err == nil {
			sizes, sizeErr := session.sizes()
			if sizeErr != nil {
				err = sizeErr
			} else {
				for index := range messages {
					messages[index].Size = sizes[messages[index].Number]
				}
			}
		}
		if err != nil {
			session.close()
			return err
		}
		if initial {
			if err := emit(MailboxEvent{
				EventID:     mailboxEventID(current.ID, "FOLDER_DISCOVERED", "INBOX", 0, 0, ""),
				EventType:   "FOLDER_DISCOVERED",
				Mailbox:     "INBOX",
				InitialSync: true,
				OccurredAt:  time.Now().UTC(),
			}); err != nil {
				session.close()
				return err
			}
		}
		currentUIDLs := make(map[string]struct{}, len(messages))
		for _, message := range messages {
			currentUIDLs[message.UIDL] = struct{}{}
			if _, exists := known[message.UIDL]; exists {
				continue
			}
			summary, err := session.summary(message)
			if err != nil {
				session.close()
				return err
			}
			event := MailboxEvent{
				EventID:     mailboxEventID(current.ID, "MESSAGE_CREATED", "INBOX", 0, 0, message.UIDL),
				EventType:   "MESSAGE_CREATED",
				InitialSync: initial,
				Message:     &summary,
				Mailbox:     "INBOX",
				OccurredAt:  time.Now().UTC(),
			}
			if err := emit(event); err != nil {
				session.close()
				return err
			}
			known[message.UIDL] = struct{}{}
			if err := persistPOP3Cursor(known, saveCursor); err != nil {
				session.close()
				return err
			}
		}
		for uidl := range known {
			if _, exists := currentUIDLs[uidl]; exists {
				continue
			}
			event := MailboxEvent{
				EventID:    mailboxEventID(current.ID, "MESSAGE_DELETED", "INBOX", 0, 0, uidl),
				EventType:  "MESSAGE_DELETED",
				Mailbox:    "INBOX",
				Message:    &MessageSummary{ID: encodePOP3MessageID(uidl), Mailbox: "INBOX"},
				OccurredAt: time.Now().UTC(),
			}
			if err := emit(event); err != nil {
				session.close()
				return err
			}
			delete(known, uidl)
			if err := persistPOP3Cursor(known, saveCursor); err != nil {
				session.close()
				return err
			}
		}
		if err := persistPOP3Cursor(known, saveCursor); err != nil {
			session.close()
			return err
		}
		session.close()
		initial = false
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func persistPOP3Cursor(known map[string]struct{}, saveCursor func(string, FolderCursor) error) error {
	uidls := make([]string, 0, len(known))
	for uidl := range known {
		uidls = append(uidls, uidl)
	}
	sort.Strings(uidls)
	return saveCursor("INBOX", FolderCursor{UIDLs: uidls, Initialized: true})
}

func isUnsupportedPOP3Command(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "not supported") ||
		strings.Contains(message, "unsupported") ||
		strings.Contains(message, "unknown command")
}

func encodePOP3MessageID(uidl string) string {
	raw, _ := json.Marshal(pop3MessageID{UIDL: uidl})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodePOP3MessageID(value string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return "", errors.New("invalid message_id")
	}
	var messageID pop3MessageID
	if err := json.Unmarshal(raw, &messageID); err != nil || messageID.UIDL == "" {
		return "", errors.New("invalid message_id")
	}
	return messageID.UIDL, nil
}

func encodePOP3Cursor(uidl string) string {
	raw, _ := json.Marshal(pop3Cursor{UIDL: uidl})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodePOP3Cursor(value string) (pop3Cursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return pop3Cursor{}, errors.New("invalid cursor")
	}
	var cursor pop3Cursor
	if err := json.Unmarshal(raw, &cursor); err != nil {
		return pop3Cursor{}, errors.New("invalid cursor")
	}
	return cursor, nil
}

func addressStrings(addresses []*mail.Address) []string {
	result := make([]string, len(addresses))
	for index, address := range addresses {
		result[index] = address.Address
	}
	return result
}
