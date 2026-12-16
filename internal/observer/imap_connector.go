package observer

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"
	"github.com/emersion/go-sasl"
)

const (
	imapFetchBatchSize  = 50
	imapRefreshInterval = 30 * time.Second
	maxFetchedMessage   = 64 << 20
)

type NetworkConnector struct {
	dialTimeout time.Duration
}

type imapConnection struct {
	*imapclient.Client
	stopCancel func() bool
}

func (connection *imapConnection) Close() error {
	if connection.stopCancel != nil {
		connection.stopCancel()
	}
	return connection.Client.Close()
}

func NewNetworkConnector() *NetworkConnector {
	return &NetworkConnector{dialTimeout: 15 * time.Second}
}

type xoauth2Client struct {
	username string
	token    string
}

func (client xoauth2Client) Start() (string, []byte, error) {
	response := "user=" + client.username + "\x01auth=Bearer " + client.token + "\x01\x01"
	return "XOAUTH2", []byte(response), nil
}

func (xoauth2Client) Next([]byte) ([]byte, error) {
	return []byte{}, nil
}

type imapCursor struct {
	Mailbox     string `json:"mailbox"`
	UIDValidity uint32 `json:"uid_validity"`
	LastUID     uint32 `json:"last_uid"`
}

type imapServerUpdate struct {
	kind   string
	seqNum uint32
	uid    uint32
	flags  []string
}

func (connector *NetworkConnector) dialIMAP(ctx context.Context, endpoint Endpoint) (*imapConnection, error) {
	address := net.JoinHostPort(endpoint.Host, strconv.Itoa(endpoint.Port))
	dialer := &net.Dialer{Timeout: connector.dialTimeout}
	options := &imapclient.Options{
		Dialer: dialer,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: endpoint.Host,
		},
	}
	var (
		client *imapclient.Client
		err    error
	)
	switch endpoint.Security {
	case SecurityImplicitTLS:
		client, err = imapclient.DialTLS(address, options)
	case SecurityStartTLS:
		client, err = imapclient.DialStartTLS(address, options)
	default:
		return nil, errors.New("unsupported IMAP TLS mode")
	}
	if err != nil {
		return nil, fmt.Errorf("connect to IMAP server: %w", err)
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = client.Close()
	})
	return &imapConnection{Client: client, stopCancel: stopCancel}, nil
}

func (connector *NetworkConnector) authenticateIMAP(client *imapclient.Client, credentials Credentials) error {
	var err error
	if credentials.AccessToken != "" {
		err = client.Authenticate(xoauth2Client{
			username: credentials.Username,
			token:    credentials.AccessToken,
		})
	} else {
		err = client.Authenticate(sasl.NewPlainClient("", credentials.Username, credentials.Password))
	}
	if err != nil {
		if isAuthenticationError(err) {
			return fmt.Errorf("%w: %v", ErrCredentialsRejected, err)
		}
		return fmt.Errorf("authenticate to IMAP server: %w", err)
	}
	return nil
}

func (connector *NetworkConnector) Test(ctx context.Context, current Observer, credentials Credentials) error {
	if current.Protocol == ProtocolPOP3 {
		session, err := connector.dialPOP3(ctx, current.Mailbox, credentials)
		if err != nil {
			return err
		}
		defer session.close()
		_, _, err = session.stat()
		return err
	}
	client, err := connector.dialIMAP(ctx, current.Mailbox)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := connector.authenticateIMAP(client.Client, credentials); err != nil {
		return err
	}
	if _, err := client.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait(); err != nil {
		return fmt.Errorf("select IMAP inbox: %w", err)
	}
	return nil
}

func (connector *NetworkConnector) Count(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	mailbox string,
) (int, error) {
	if mailbox == "" {
		mailbox = "INBOX"
	}
	if current.Protocol == ProtocolPOP3 {
		session, err := connector.dialPOP3(ctx, current.Mailbox, credentials)
		if err != nil {
			return 0, err
		}
		defer session.close()
		count, _, err := session.stat()
		return count, err
	}
	client, err := connector.openIMAP(ctx, current, credentials)
	if err != nil {
		return 0, err
	}
	defer client.Close()
	selected, err := client.Select(mailbox, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return 0, fmt.Errorf("select IMAP mailbox: %w", err)
	}
	return int(selected.NumMessages), nil
}

func (connector *NetworkConnector) Folders(
	ctx context.Context,
	current Observer,
	credentials Credentials,
) ([]string, error) {
	if current.Protocol == ProtocolPOP3 {
		return []string{"INBOX"}, nil
	}
	client, err := connector.openIMAP(ctx, current, credentials)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	mailboxes, err := client.List("", "*", nil).Collect()
	if err != nil {
		return nil, fmt.Errorf("list IMAP mailboxes: %w", err)
	}
	result := make([]string, 0, len(mailboxes))
	for _, mailbox := range mailboxes {
		if mailbox != nil && !strings.Contains(stringListValue(mailbox.Attrs), "\\Noselect") {
			result = append(result, mailbox.Mailbox)
		}
	}
	sort.Strings(result)
	return result, nil
}

func (connector *NetworkConnector) List(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	request OperationRequest,
) (OperationResult, error) {
	if current.Protocol == ProtocolPOP3 {
		return connector.listPOP3(ctx, current, credentials, request)
	}
	client, err := connector.openIMAP(ctx, current, credentials)
	if err != nil {
		return OperationResult{}, err
	}
	defer client.Close()
	return listIMAP(client.Client, request.Mailbox, request.Cursor, request.Limit)
}

func (connector *NetworkConnector) Fetch(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	mailbox, messageID string,
) ([]byte, error) {
	if current.Protocol == ProtocolPOP3 {
		return connector.fetchPOP3(ctx, current, credentials, messageID)
	}
	client, err := connector.openIMAP(ctx, current, credentials)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	decoded, err := decodeIMAPMessageID(messageID)
	if err != nil {
		return nil, err
	}
	if decoded.Mailbox != mailbox {
		return nil, errors.New("message does not belong to requested mailbox")
	}
	selected, err := client.Select(mailbox, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return nil, fmt.Errorf("select IMAP mailbox: %w", err)
	}
	if selected.UIDValidity != decoded.UIDValidity {
		return nil, errors.New("message mailbox changed; refresh the message list")
	}
	uidSet := imap.UIDSetNum(imap.UID(decoded.LastUID))
	command := client.Fetch(uidSet, &imap.FetchOptions{
		UID:         true,
		BodySection: []*imap.FetchItemBodySection{{Peek: true}},
	})
	defer command.Close()
	for message := command.Next(); message != nil; message = command.Next() {
		for item := message.Next(); item != nil; item = message.Next() {
			body, ok := item.(imapclient.FetchItemDataBodySection)
			if !ok || body.Literal == nil {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(body.Literal, maxFetchedMessage+1))
			if err != nil {
				return nil, fmt.Errorf("read IMAP message: %w", err)
			}
			if len(data) > maxFetchedMessage {
				return nil, errors.New("message exceeds 64 MiB")
			}
			return data, nil
		}
	}
	return nil, errors.New("message not found")
}

func (connector *NetworkConnector) Watch(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	emit func(MailboxEvent) error,
	saveCursor func(string, FolderCursor) error,
	removeCursor func(string) error,
) error {
	if current.Protocol == ProtocolPOP3 {
		return connector.watchPOP3(ctx, current, credentials, emit, saveCursor, removeCursor)
	}
	return connector.watchIMAP(ctx, current, credentials, emit, saveCursor, removeCursor)
}

func (connector *NetworkConnector) openIMAP(
	ctx context.Context,
	current Observer,
	credentials Credentials,
) (*imapConnection, error) {
	client, err := connector.dialIMAP(ctx, current.Mailbox)
	if err != nil {
		return nil, err
	}
	if err := connector.authenticateIMAP(client.Client, credentials); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

func listIMAP(client *imapclient.Client, mailbox, cursorToken string, limit int) (OperationResult, error) {
	if mailbox == "" {
		mailbox = "INBOX"
	}
	selected, err := client.Select(mailbox, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return OperationResult{}, fmt.Errorf("select IMAP mailbox: %w", err)
	}
	if selected.UIDValidity == 0 {
		return OperationResult{}, errors.New("IMAP server returned zero UIDVALIDITY")
	}
	lastUID := uint32(0)
	if cursorToken != "" {
		cursor, err := decodeIMAPCursor(cursorToken)
		if err != nil {
			return OperationResult{}, err
		}
		if cursor.Mailbox != mailbox {
			return OperationResult{}, errors.New("cursor belongs to a different mailbox")
		}
		if cursor.UIDValidity == selected.UIDValidity {
			lastUID = cursor.LastUID
		}
	}
	uidData, err := client.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		return OperationResult{}, fmt.Errorf("search IMAP mailbox: %w", err)
	}
	uids := uidData.AllUIDs()
	filtered := make([]imap.UID, 0, len(uids))
	for _, uid := range uids {
		if uint32(uid) > lastUID {
			filtered = append(filtered, uid)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i] < filtered[j] })
	result := OperationResult{Messages: make([]MessageSummary, 0)}
	if len(filtered) == 0 {
		result.NextCursor = encodeIMAPCursor(imapCursor{
			Mailbox: mailbox, UIDValidity: selected.UIDValidity, LastUID: lastUID,
		})
		return result, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	end := len(filtered)
	if end > limit {
		end = limit
		result.HasMore = true
	}
	result.Messages, err = fetchIMAPSummaries(client, mailbox, selected.UIDValidity, filtered[:end])
	if err != nil {
		return OperationResult{}, err
	}
	cursorUID := lastUID
	if end > 0 {
		cursorUID = uint32(filtered[end-1])
	}
	result.NextCursor = encodeIMAPCursor(imapCursor{
		Mailbox: mailbox, UIDValidity: selected.UIDValidity, LastUID: cursorUID,
	})
	return result, nil
}

func fetchIMAPSummaries(
	client *imapclient.Client,
	mailbox string,
	uidValidity uint32,
	uids []imap.UID,
) ([]MessageSummary, error) {
	result := make([]MessageSummary, 0, len(uids))
	for start := 0; start < len(uids); start += imapFetchBatchSize {
		end := start + imapFetchBatchSize
		if end > len(uids) {
			end = len(uids)
		}
		set := imap.UIDSetNum(uids[start:end]...)
		command := client.Fetch(set, &imap.FetchOptions{
			UID:           true,
			Envelope:      true,
			Flags:         true,
			InternalDate:  true,
			RFC822Size:    true,
			BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		})
		for message := command.Next(); message != nil; message = command.Next() {
			summary := MessageSummary{Mailbox: mailbox, UIDValidity: uidValidity}
			for item := message.Next(); item != nil; item = message.Next() {
				switch data := item.(type) {
				case imapclient.FetchItemDataUID:
					summary.UID = uint32(data.UID)
					summary.ID = encodeIMAPMessageID(imapCursor{
						Mailbox: mailbox, UIDValidity: uidValidity, LastUID: uint32(data.UID),
					})
				case imapclient.FetchItemDataEnvelope:
					if data.Envelope != nil {
						summary.Subject = data.Envelope.Subject
						summary.From = imapAddresses(data.Envelope.From)
						summary.To = imapAddresses(data.Envelope.To)
					}
				case imapclient.FetchItemDataInternalDate:
					summary.InternalDate = data.Time
				case imapclient.FetchItemDataRFC822Size:
					if data.Size > 0 {
						summary.Size = data.Size
					}
				case imapclient.FetchItemDataFlags:
					summary.Flags = make([]string, len(data.Flags))
					for i, flag := range data.Flags {
						summary.Flags[i] = string(flag)
					}
				case imapclient.FetchItemDataBodyStructure:
					summary.HasAttachments = hasIMAPAttachments(data.BodyStructure)
				}
			}
			result = append(result, summary)
		}
		if err := command.Close(); err != nil {
			return nil, fmt.Errorf("fetch IMAP message metadata: %w", err)
		}
	}
	return result, nil
}

func (connector *NetworkConnector) watchIMAP(
	ctx context.Context,
	current Observer,
	credentials Credentials,
	emit func(MailboxEvent) error,
	saveCursor func(string, FolderCursor) error,
	removeCursor func(string) error,
) error {
	changes := make(chan struct{}, 1)
	updates := make(chan imapServerUpdate, 64)
	options := &imapclient.Options{
		Dialer: &net.Dialer{Timeout: connector.dialTimeout},
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: current.Mailbox.Host,
		},
		UnilateralDataHandler: &imapclient.UnilateralDataHandler{
			Mailbox: func(data *imapclient.UnilateralDataMailbox) {
				if data.NumMessages != nil {
					signalChange(changes)
				}
			},
			Expunge: func(seqNum uint32) {
				select {
				case updates <- imapServerUpdate{kind: "expunge", seqNum: seqNum}:
				default:
				}
				signalChange(changes)
			},
			Fetch: func(data *imapclient.FetchMessageData) {
				if update, ok := consumeUnilateralFetch(data); ok {
					select {
					case updates <- update:
					default:
					}
					signalChange(changes)
				}
			},
		},
	}
	address := net.JoinHostPort(current.Mailbox.Host, strconv.Itoa(current.Mailbox.Port))
	var (
		client *imapclient.Client
		err    error
	)
	if current.Mailbox.Security == SecurityImplicitTLS {
		client, err = imapclient.DialTLS(address, options)
	} else {
		client, err = imapclient.DialStartTLS(address, options)
	}
	if err != nil {
		return fmt.Errorf("connect to IMAP server: %w", err)
	}
	defer client.Close()
	context.AfterFunc(ctx, func() {
		_ = client.Close()
	})
	if err := connector.authenticateIMAP(client, credentials); err != nil {
		return err
	}

	syncMailboxes := func() error {
		mailboxes, err := client.List("", "*", nil).Collect()
		if err != nil {
			return fmt.Errorf("list IMAP mailboxes: %w", err)
		}
		names := make(map[string]struct{}, len(mailboxes))
		for _, data := range mailboxes {
			if data == nil || strings.Contains(strings.ToLower(stringListValue(data.Attrs)), "\\noselect") {
				continue
			}
			names[data.Mailbox] = struct{}{}
			if err := syncIMAPMailbox(client, current, data.Mailbox, emit, saveCursor); err != nil {
				return err
			}
		}
		for mailbox := range current.Cursors {
			if _, exists := names[mailbox]; !exists {
				event := MailboxEvent{
					EventID:    mailboxEventID(current.ID, "FOLDER_DELETED", mailbox, 0, 0, ""),
					EventType:  "FOLDER_DELETED",
					Mailbox:    mailbox,
					OccurredAt: time.Now().UTC(),
				}
				if err := emit(event); err != nil {
					return err
				}
				if err := removeCursor(mailbox); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := syncMailboxes(); err != nil {
		return err
	}

	refresh := time.NewTicker(imapRefreshInterval)
	defer refresh.Stop()
	for ctx.Err() == nil {
		selected, err := client.Select("INBOX", &imap.SelectOptions{ReadOnly: true}).Wait()
		if err != nil {
			return fmt.Errorf("select IMAP inbox for IDLE: %w", err)
		}
		sequenceUIDs, err := fetchIMAPSequenceUIDs(client, selected.NumMessages)
		if err != nil {
			return err
		}
		idle, err := client.Idle()
		if err != nil {
			return fmt.Errorf("start IMAP IDLE: %w", err)
		}
		idleDone := make(chan error, 1)
		go func() { idleDone <- idle.Wait() }()
		changed := false
		idleFinished := false
		var pendingUpdates []imapServerUpdate
		select {
		case <-ctx.Done():
		case <-changes:
			changed = true
		case update := <-updates:
			changed = true
			pendingUpdates = append(pendingUpdates, update)
		case <-refresh.C:
			changed = true
		case err := <-idleDone:
			idleFinished = true
			if err != nil {
				return fmt.Errorf("IMAP IDLE: %w", err)
			}
			changed = true
		}
		if !idleFinished {
			if err := idle.Close(); err != nil {
				return fmt.Errorf("stop IMAP IDLE: %w", err)
			}
			if err := <-idleDone; err != nil {
				return fmt.Errorf("finish IMAP IDLE: %w", err)
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if changed {
			for {
				select {
				case update := <-updates:
					pendingUpdates = append(pendingUpdates, update)
				default:
					goto updatesReceived
				}
			}
		updatesReceived:
			for _, update := range pendingUpdates {
				if err := emitIMAPServerUpdate(current, selected.UIDValidity, update, sequenceUIDs, emit); err != nil {
					return err
				}
			}
			for {
				select {
				case <-changes:
				default:
					goto drained
				}
			}
		drained:
			if err := syncMailboxes(); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func syncIMAPMailbox(
	client *imapclient.Client,
	current Observer,
	mailbox string,
	emit func(MailboxEvent) error,
	saveCursor func(string, FolderCursor) error,
) error {
	selected, err := client.Select(mailbox, &imap.SelectOptions{ReadOnly: true}).Wait()
	if err != nil {
		return fmt.Errorf("select IMAP mailbox %q: %w", mailbox, err)
	}
	if selected.UIDValidity == 0 {
		return fmt.Errorf("IMAP mailbox %q returned zero UIDVALIDITY", mailbox)
	}
	cursor, hasCursor := current.Cursors[mailbox]
	initialSync := !hasCursor || cursor.UIDValidity != selected.UIDValidity
	lastUID := uint32(0)
	if hasCursor && cursor.UIDValidity == selected.UIDValidity {
		lastUID = cursor.LastUID
	}
	if initialSync {
		cursor = FolderCursor{UIDValidity: selected.UIDValidity}
		if err := saveCursor(mailbox, cursor); err != nil {
			return err
		}
		event := MailboxEvent{
			EventID:     mailboxEventID(current.ID, "FOLDER_DISCOVERED", mailbox, selected.UIDValidity, 0, ""),
			EventType:   "FOLDER_DISCOVERED",
			Mailbox:     mailbox,
			UIDValidity: selected.UIDValidity,
			InitialSync: true,
			OccurredAt:  time.Now().UTC(),
		}
		if err := emit(event); err != nil {
			return err
		}
	}
	search, err := client.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		return fmt.Errorf("search IMAP mailbox %q: %w", mailbox, err)
	}
	uids := search.AllUIDs()
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	for start := 0; start < len(uids); start += imapFetchBatchSize {
		end := start + imapFetchBatchSize
		if end > len(uids) {
			end = len(uids)
		}
		candidateUIDs := make([]imap.UID, 0, end-start)
		for _, uid := range uids[start:end] {
			if uint32(uid) > lastUID {
				candidateUIDs = append(candidateUIDs, uid)
			}
		}
		if len(candidateUIDs) == 0 {
			continue
		}
		summaries, err := fetchIMAPSummaries(client, mailbox, selected.UIDValidity, candidateUIDs)
		if err != nil {
			return err
		}
		for _, summary := range summaries {
			event := MailboxEvent{
				EventID:     mailboxEventID(current.ID, "MESSAGE_CREATED", mailbox, selected.UIDValidity, summary.UID, ""),
				EventType:   "MESSAGE_CREATED",
				InitialSync: initialSync,
				Message:     &summary,
				Mailbox:     mailbox,
				UID:         summary.UID,
				UIDValidity: selected.UIDValidity,
				OccurredAt:  time.Now().UTC(),
			}
			if err := emit(event); err != nil {
				return err
			}
			lastUID = summary.UID
		}
	}
	return saveCursor(mailbox, FolderCursor{
		UIDValidity: selected.UIDValidity,
		LastUID:     lastUID,
	})
}

func consumeUnilateralFetch(message *imapclient.FetchMessageData) (imapServerUpdate, bool) {
	if message == nil {
		return imapServerUpdate{}, false
	}
	update := imapServerUpdate{kind: "flags", seqNum: message.SeqNum}
	for item := message.Next(); item != nil; item = message.Next() {
		switch data := item.(type) {
		case imapclient.FetchItemDataUID:
			update.uid = uint32(data.UID)
		case imapclient.FetchItemDataFlags:
			update.flags = make([]string, len(data.Flags))
			for i, flag := range data.Flags {
				update.flags[i] = string(flag)
			}
		}
	}
	return update, update.uid > 0 && update.flags != nil
}

func fetchIMAPSequenceUIDs(client *imapclient.Client, messageCount uint32) (map[uint32]uint32, error) {
	result := make(map[uint32]uint32, messageCount)
	if messageCount == 0 {
		return result, nil
	}
	set := imap.SeqSet(nil)
	set.AddRange(1, messageCount)
	command := client.Fetch(set, &imap.FetchOptions{UID: true})
	for message := command.Next(); message != nil; message = command.Next() {
		uid := uint32(0)
		for item := message.Next(); item != nil; item = message.Next() {
			if data, ok := item.(imapclient.FetchItemDataUID); ok {
				uid = uint32(data.UID)
			}
		}
		if uid > 0 {
			result[message.SeqNum] = uid
		}
	}
	if err := command.Close(); err != nil {
		return nil, fmt.Errorf("map IMAP message sequence numbers: %w", err)
	}
	return result, nil
}

func emitIMAPServerUpdate(
	current Observer,
	uidValidity uint32,
	update imapServerUpdate,
	sequenceUIDs map[uint32]uint32,
	emit func(MailboxEvent) error,
) error {
	if update.kind == "expunge" {
		uid := sequenceUIDs[update.seqNum]
		if uid > 0 {
			summary := MessageSummary{
				ID:          encodeIMAPMessageID(imapCursor{Mailbox: "INBOX", UIDValidity: uidValidity, LastUID: uid}),
				Mailbox:     "INBOX",
				UIDValidity: uidValidity,
				UID:         uid,
			}
			event := MailboxEvent{
				EventID:     mailboxEventID(current.ID, "MESSAGE_DELETED", "INBOX", uidValidity, uid, ""),
				EventType:   "MESSAGE_DELETED",
				Message:     &summary,
				Mailbox:     "INBOX",
				UID:         uid,
				UIDValidity: uidValidity,
				OccurredAt:  time.Now().UTC(),
			}
			if err := emit(event); err != nil {
				return err
			}
		}
		delete(sequenceUIDs, update.seqNum)
		for sequence, currentUID := range sequenceUIDs {
			if sequence > update.seqNum {
				delete(sequenceUIDs, sequence)
				sequenceUIDs[sequence-1] = currentUID
			}
		}
		return nil
	}
	cursor, exists := current.Cursors["INBOX"]
	if !exists || cursor.UIDValidity != uidValidity || update.uid > cursor.LastUID {
		return nil
	}
	summary := MessageSummary{
		ID:          encodeIMAPMessageID(imapCursor{Mailbox: "INBOX", UIDValidity: uidValidity, LastUID: update.uid}),
		Mailbox:     "INBOX",
		UIDValidity: uidValidity,
		UID:         update.uid,
		Flags:       update.flags,
	}
	event := MailboxEvent{
		EventID:     mailboxEventID(current.ID, "MESSAGE_FLAGS_CHANGED", "INBOX", uidValidity, update.uid, strings.Join(update.flags, ",")),
		EventType:   "MESSAGE_FLAGS_CHANGED",
		Message:     &summary,
		Mailbox:     "INBOX",
		UID:         update.uid,
		UIDValidity: uidValidity,
		OccurredAt:  time.Now().UTC(),
	}
	return emit(event)
}

func imapAddresses(addresses []imap.Address) []string {
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if value := address.Addr(); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func hasIMAPAttachments(structure imap.BodyStructure) bool {
	if structure == nil {
		return false
	}
	hasAttachments := false
	structure.Walk(func(_ []int, part imap.BodyStructure) bool {
		if disposition := part.Disposition(); disposition != nil &&
			(strings.EqualFold(disposition.Value, "attachment") || disposition.Params["filename"] != "") {
			hasAttachments = true
			return false
		}
		if single, ok := part.(*imap.BodyStructureSinglePart); ok && single.Filename() != "" {
			hasAttachments = true
			return false
		}
		return true
	})
	return hasAttachments
}

func encodeIMAPMessageID(cursor imapCursor) string {
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeIMAPMessageID(value string) (imapCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return imapCursor{}, errors.New("invalid message_id")
	}
	var cursor imapCursor
	if err := json.Unmarshal(raw, &cursor); err != nil ||
		cursor.Mailbox == "" || cursor.UIDValidity == 0 || cursor.LastUID == 0 {
		return imapCursor{}, errors.New("invalid message_id")
	}
	return cursor, nil
}

func encodeIMAPCursor(cursor imapCursor) string {
	raw, _ := json.Marshal(cursor)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func decodeIMAPCursor(value string) (imapCursor, error) {
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return imapCursor{}, errors.New("invalid cursor")
	}
	var cursor imapCursor
	if err := json.Unmarshal(raw, &cursor); err != nil ||
		cursor.Mailbox == "" || cursor.UIDValidity == 0 {
		return imapCursor{}, errors.New("invalid cursor")
	}
	return cursor, nil
}

func mailboxEventID(observerID, eventType, mailbox string, uidValidity, uid uint32, detail string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(
		"%s:%s:%s:%d:%d:%s", observerID, eventType, mailbox, uidValidity, uid, detail,
	)))
}

func signalChange(changes chan<- struct{}) {
	select {
	case changes <- struct{}{}:
	default:
	}
}

func isAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "authenticate") ||
		strings.Contains(message, "authentication") ||
		strings.Contains(message, "invalid credentials") ||
		strings.Contains(message, "invalid token") ||
		strings.Contains(message, "expired token") ||
		strings.Contains(message, "login failed")
}

func stringListValue(values []imap.MailboxAttr) string {
	result := make([]string, len(values))
	for i, value := range values {
		result[i] = string(value)
	}
	return strings.Join(result, " ")
}

func parseMessageCount(raw string) (int, error) {
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, fmt.Errorf("invalid message count %q", raw)
	}
	return value, nil
}

func readLimited(reader io.Reader, limit int64) ([]byte, error) {
	value, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(value)) > limit {
		return nil, fmt.Errorf("message exceeds %d bytes", limit)
	}
	return value, nil
}

func cursorFromMessageID(mailbox, messageID string) (imapCursor, error) {
	cursor, err := decodeIMAPMessageID(messageID)
	if err != nil {
		return imapCursor{}, err
	}
	if mailbox != "" && cursor.Mailbox != mailbox {
		return imapCursor{}, errors.New("message does not belong to requested mailbox")
	}
	return cursor, nil
}

func sortMessageSummaries(messages []MessageSummary) {
	sort.SliceStable(messages, func(i, j int) bool {
		if messages[i].UID == messages[j].UID {
			return messages[i].InternalDate.Before(messages[j].InternalDate)
		}
		return messages[i].UID < messages[j].UID
	})
}
