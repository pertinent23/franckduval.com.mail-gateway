package imapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
)

const (
	protocol       = "imap"
	appendMaxBytes = 25 << 20
	pollInterval   = 5 * time.Second
)

// NewServer creates an IMAP server whose sessions delegate to subscriber APIs.
func NewServer(subscriptions SubscriptionLookup, service Service, tlsConfig *tls.Config) *imapserver.Server {
	return imapserver.New(&imapserver.Options{
		TLSConfig:    tlsConfig,
		InsecureAuth: tlsConfig == nil,
		Caps: imap.CapSet{
			imap.CapIMAP4rev1:    {},
			imap.CapUIDPlus:      {},
			imap.CapESearch:      {},
			imap.CapListExtended: {},
			imap.CapListStatus:   {},
			imap.CapSpecialUse:   {},
			imap.CapChildren:     {},
			imap.CapStatusSize:   {},
			imap.CapBinary:       {},
			imap.CapLiteralPlus:  {},
		},
		NewSession: func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			ctx, cancel := context.WithCancel(context.Background())
			remoteAddr, localAddr, tlsActive := inspectIMAPConn(conn)
			session := &Session{
				id:         nextIMAPSessionID(),
				conn:       conn,
				remoteAddr: remoteAddr,
				localAddr:  localAddr,
				ctx:        ctx,
				cancel:     cancel,
				registry:   subscriptions,
				service:    service,
			}
			session.logf("connected (local=%q tls=%t) -> S: * OK IMAP server ready", localAddr, tlsActive)
			return session, nil, nil
		},
	})
}

// AppendLimit advertises the maximum accepted APPEND message size (25 MiB).
func (session *Session) AppendLimit() uint32 {
	return appendMaxBytes
}

// Close cancels pending backend requests when the IMAP connection ends.
func (session *Session) Close() error {
	if session.cancel != nil {
		session.cancel()
	}
	if session.id > 0 {
		session.logf("disconnected (user=%q)", session.email)
	}
	return nil
}

// Login authenticates the user through the matching subscription's auth endpoint.
func (session *Session) Login(username, password string) error {
	username = strings.TrimSpace(username)
	reason, err := session.login(username, password)
	if err != nil {
		session.logf(
			"C: LOGIN %q [REDACTED] -> S: %s (reason=%s)",
			username,
			describeIMAPReply("", err),
			reason,
		)
		return err
	}
	session.logf(
		"C: LOGIN %q [REDACTED] -> S: OK Logged in (sub=%q tls=%t)",
		username,
		session.subscription.ID,
		session.isTLS(),
	)
	return nil
}

// login validates user credentials against the matched subscription's auth_url.
func (session *Session) login(username, password string) (string, error) {
	if username == "" {
		return "empty username", imapserver.ErrAuthFailed
	}
	subscription, err := session.registry.Match(username)
	if err != nil || subscription == nil {
		return "no matching subscription", imapserver.ErrAuthFailed
	}
	if subscription.AuthURL == "" {
		return "subscription missing auth_url", imapserver.ErrAuthFailed
	}
	if err := session.service.Authenticate(session.ctx, subscription.AuthURL, protocol, username, username, password); err != nil {
		if errors.Is(err, backend.ErrUnauthorized) {
			return "rejected by subscriber auth_url", imapserver.ErrAuthFailed
		}
		return "auth_url callback error", fmt.Errorf("authentication service unavailable: %w", err)
	}
	session.email = username
	session.subscription = subscription
	return "", nil
}

// Select selects a mailbox and returns its subscriber-provided status.
func (session *Session) Select(mailbox string, options *imap.SelectOptions) (*imap.SelectData, error) {
	readOnlyRequested := options != nil && options.ReadOnly
	commandName := "SELECT"
	if readOnlyRequested {
		commandName = "EXAMINE"
	}
	var response selectResponse
	if err := session.execute("SELECT", map[string]any{
		"mailbox":   mailbox,
		"read_only": readOnlyRequested,
	}, &response); err != nil {
		session.logf("C: %s %q -> S: %s", commandName, mailbox, describeIMAPReply("", err))
		return nil, err
	}
	session.mailbox = mailbox
	session.readOnly = readOnlyRequested || response.ReadOnly
	uidNext := response.UIDNext
	if uidNext == 0 {
		uidNext = 1
	}
	uidValidity := response.UIDValidity
	if uidValidity == 0 {
		uidValidity = 1
	}
	mode := "READ-WRITE"
	if session.readOnly {
		mode = "READ-ONLY"
	}
	session.logf(
		"C: %s %q -> S: OK [%s] %s completed (exists=%d recent=%d unseen=%d uidvalidity=%d uidnext=%d flags=%v)",
		commandName,
		mailbox,
		mode,
		commandName,
		response.NumMessages,
		response.NumRecent,
		response.FirstUnseenSeqNum,
		uidValidity,
		uidNext,
		response.Flags,
	)
	return &imap.SelectData{
		Flags:             response.Flags,
		PermanentFlags:    response.PermanentFlags,
		NumMessages:       response.NumMessages,
		FirstUnseenSeqNum: response.FirstUnseenSeqNum,
		NumRecent:         response.NumRecent,
		UIDNext:           uidNext,
		UIDValidity:       uidValidity,
		ReadOnly:          session.readOnly,
	}, nil
}

// Create asks the subscriber to create a mailbox.
func (session *Session) Create(mailbox string, options *imap.CreateOptions) error {
	err := session.execute("CREATE", map[string]any{"mailbox": mailbox}, nil)
	session.logf("C: CREATE %q -> S: %s", mailbox, describeIMAPReply("CREATE completed", err))
	return err
}

// Delete asks the subscriber to delete a mailbox.
func (session *Session) Delete(mailbox string) error {
	err := session.execute("DELETE", map[string]any{"mailbox": mailbox}, nil)
	session.logf("C: DELETE %q -> S: %s", mailbox, describeIMAPReply("DELETE completed", err))
	return err
}

// Rename asks the subscriber to rename a mailbox.
func (session *Session) Rename(mailbox, newName string, options *imap.RenameOptions) error {
	err := session.execute("RENAME", map[string]any{"mailbox": mailbox, "new_name": newName}, nil)
	session.logf("C: RENAME %q %q -> S: %s", mailbox, newName, describeIMAPReply("RENAME completed", err))
	return err
}

// Subscribe asks the subscriber to subscribe the current user to a mailbox.
func (session *Session) Subscribe(mailbox string) error {
	err := session.execute("SUBSCRIBE", map[string]any{"mailbox": mailbox}, nil)
	session.logf("C: SUBSCRIBE %q -> S: %s", mailbox, describeIMAPReply("SUBSCRIBE completed", err))
	return err
}

// Unsubscribe asks the subscriber to remove the current user's mailbox subscription.
func (session *Session) Unsubscribe(mailbox string) error {
	err := session.execute("UNSUBSCRIBE", map[string]any{"mailbox": mailbox}, nil)
	session.logf("C: UNSUBSCRIBE %q -> S: %s", mailbox, describeIMAPReply("UNSUBSCRIBE completed", err))
	return err
}

// List streams the subscriber's matching mailboxes to the IMAP client.
func (session *Session) List(writer *imapserver.ListWriter, reference string, patterns []string, options *imap.ListOptions) error {
	var response listResponse
	if err := session.execute("LIST", map[string]any{
		"reference": reference,
		"patterns":  patterns,
		"options":   marshalListOptions(options),
	}, &response); err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf("C: LIST ref=%q patterns=%v -> S: %s", reference, patterns, describeIMAPReply("", err))
		return err
	}
	names := make([]string, 0, len(response.Mailboxes))
	for _, mailbox := range response.Mailboxes {
		var delimiter rune
		if len(mailbox.Delimiter) > 0 {
			delimiter = []rune(mailbox.Delimiter)[0]
		}
		if err := writer.WriteList(&imap.ListData{
			Attrs:   mailbox.Attributes,
			Delim:   delimiter,
			Mailbox: mailbox.Name,
			Status:  mailbox.Status.toIMAP(mailbox.Name),
		}); err != nil {
			session.logf("C: LIST ref=%q patterns=%v -> S: write error (%v)", reference, patterns, err)
			return err
		}
		names = append(names, fmt.Sprintf("%s%v", mailbox.Name, mailbox.Attributes))
	}
	selectSubscribed := options != nil && options.SelectSubscribed
	selectSpecialUse := options != nil && options.SelectSpecialUse
	returnStatus := options != nil && options.ReturnStatus != nil
	session.logf(
		"C: LIST ref=%q patterns=%v (subscribed=%t special_use=%t return_status=%t) -> S: OK LIST completed (%d mailboxes: %v)",
		reference,
		patterns,
		selectSubscribed,
		selectSpecialUse,
		returnStatus,
		len(response.Mailboxes),
		names,
	)
	return nil
}

// Status returns the requested status fields for a mailbox.
func (session *Session) Status(mailbox string, options *imap.StatusOptions) (*imap.StatusData, error) {
	var response statusData
	if err := session.execute("STATUS", map[string]any{
		"mailbox": mailbox,
		"options": marshalStatusOptions(options),
	}, &response); err != nil {
		session.logf("C: STATUS %q (%s) -> S: %s", mailbox, describeStatusOptions(options), describeIMAPReply("", err))
		return nil, err
	}
	result := response.toIMAP(mailbox)
	session.logf(
		"C: STATUS %q (%s) -> S: * STATUS %q (messages=%d recent=%d unseen=%d uidnext=%d uidvalidity=%d size=%d) / OK STATUS completed",
		mailbox,
		describeStatusOptions(options),
		mailbox,
		*result.NumMessages,
		*result.NumRecent,
		*result.NumUnseen,
		result.UIDNext,
		result.UIDValidity,
		*result.Size,
	)
	return result, nil
}

// Append forwards a bounded RFC 5322 message to the selected subscriber mailbox.
func (session *Session) Append(mailbox string, reader imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	message, err := io.ReadAll(io.LimitReader(reader, appendMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read appended message: %w", err)
	}
	if len(message) > appendMaxBytes {
		tooBigErr := &imap.Error{
			Type: imap.StatusResponseTypeNo,
			Code: imap.ResponseCodeTooBig,
			Text: fmt.Sprintf("Appended message exceeds %d bytes", appendMaxBytes),
		}
		session.logf("C: APPEND %q (%d bytes) -> S: %s", mailbox, len(message), describeIMAPReply("", tooBigErr))
		return nil, tooBigErr
	}

	flags := options.Flags
	if flags == nil {
		flags = []imap.Flag{}
	}
	internalDate := options.Time
	if internalDate.IsZero() {
		internalDate = extractMessageDateOrNow(message)
	}

	var response appendResponse
	err = session.execute("APPEND", map[string]any{
		"mailbox":       mailbox,
		"flags":         flags,
		"internal_date": internalDate,
		"raw_message":   message,
	}, &response)
	if err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf(
			"C: APPEND %q flags=%v date=%s (%d bytes) -> S: %s",
			mailbox,
			flags,
			internalDate.UTC().Format(time.RFC3339),
			len(message),
			describeIMAPReply("", err),
		)
		return nil, err
	}
	if response.UIDValidity == 0 || response.UID == 0 {
		session.logf(
			"C: APPEND %q flags=%v date=%s (%d bytes) -> S: OK APPEND completed",
			mailbox,
			flags,
			internalDate.UTC().Format(time.RFC3339),
			len(message),
		)
		return nil, nil
	}
	session.logf(
		"C: APPEND %q flags=%v date=%s (%d bytes) -> S: OK [APPENDUID %d %d] APPEND completed",
		mailbox,
		flags,
		internalDate.UTC().Format(time.RFC3339),
		len(message),
		response.UIDValidity,
		response.UID,
	)
	return &imap.AppendData{UIDValidity: response.UIDValidity, UID: response.UID}, nil
}

// Poll requests and writes opportunistic mailbox changes for the selected mailbox.
// Because go-imap invokes Poll right before writing the tagged OK of completed commands
// (SEARCH, FETCH, APPEND, STORE, LIST, STATUS) and closes the connection on error,
// opportunistic poll failures are logged without aborting the completed command.
func (session *Session) Poll(writer *imapserver.UpdateWriter, allowExpunge bool) error {
	if err := session.poll(session.ctx, writer, allowExpunge); err != nil {
		session.logf("POLL on %q skipped: %v", session.mailbox, err)
	}
	return nil
}

// poll performs one subscriber poll using the provided cancellation context.
func (session *Session) poll(ctx context.Context, writer *imapserver.UpdateWriter, allowExpunge bool) error {
	if session.mailbox == "" {
		return nil
	}
	var response pollResponse
	if err := session.executeContext(ctx, "POLL", map[string]any{
		"mailbox":       session.mailbox,
		"allow_expunge": allowExpunge,
	}, &response); err != nil {
		if errors.Is(err, backend.ErrMissingData) {
			return nil
		}
		return err
	}
	if len(response.Updates) > 0 {
		session.logf("S: * POLL updates on %q (%d updates)", session.mailbox, len(response.Updates))
	}
	return writeUpdates(writer, response.Updates)
}

// Idle polls for mailbox changes until the client ends IDLE or the session closes.
func (session *Session) Idle(writer *imapserver.UpdateWriter, stop <-chan struct{}) error {
	session.logf("C: IDLE (mailbox=%q) -> S: + idling", session.mailbox)
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			session.logf("C: DONE -> S: OK IDLE completed")
			return nil
		case <-session.ctx.Done():
			return nil
		case <-ticker.C:
			pollContext, cancel := context.WithCancel(session.ctx)
			pollDone := make(chan struct{})
			go func() {
				select {
				case <-stop:
					cancel()
				case <-pollDone:
				}
			}()
			err := session.poll(pollContext, writer, true)
			close(pollDone)
			cancel()
			cancelled := errors.Is(err, context.Canceled) && (isClosed(stop) || session.ctx.Err() != nil)
			if err != nil && !cancelled && !isUnsupportedPollError(err) {
				session.logf("IDLE poll failed on %q: %v", session.mailbox, err)
				return err
			}
		}
	}
}

// Unselect clears the selected mailbox without closing the IMAP session.
func (session *Session) Unselect() error {
	previous := session.mailbox
	session.mailbox = ""
	session.readOnly = false
	session.logf("C: UNSELECT %q -> S: OK UNSELECT completed", previous)
	return nil
}

// Expunge removes messages selected for deletion and reports their sequence numbers.
func (session *Session) Expunge(writer *imapserver.ExpungeWriter, uids *imap.UIDSet) error {
	commandName := "EXPUNGE"
	var uidSet string
	if uids != nil {
		commandName = "UID EXPUNGE"
		uidSet = uids.String()
	}
	if session.readOnly {
		err := readOnlyError()
		session.logf("C: %s %s -> S: %s", commandName, uidSet, describeIMAPReply("", err))
		return err
	}
	var response expungeResponse
	if err := session.execute("EXPUNGE", map[string]any{
		"mailbox": session.mailbox,
		"uids":    uidSet,
	}, &response); err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf("C: %s %s -> S: %s", commandName, uidSet, describeIMAPReply("", err))
		return err
	}
	expungedCount := 0
	for _, sequenceNumber := range response.SequenceNumbers {
		if sequenceNumber == 0 {
			continue
		}
		if err := writer.WriteExpunge(sequenceNumber); err != nil {
			return err
		}
		expungedCount++
	}
	session.logf("C: %s %s -> S: OK %s completed (%d expunged)", commandName, uidSet, commandName, expungedCount)
	return nil
}

// Search converts the subscriber's search response to the IMAP result model.
func (session *Session) Search(kind imapserver.NumKind, criteria *imap.SearchCriteria, options *imap.SearchOptions) (*imap.SearchData, error) {
	commandName := "SEARCH"
	if kind == imapserver.NumKindUID {
		commandName = "UID SEARCH"
	}
	criteriaSummary := describeSearchCriteria(criteria)
	optionsSummary := describeSearchOptions(options)

	var response searchResponse
	if err := session.execute("SEARCH", map[string]any{
		"mailbox":  session.mailbox,
		"criteria": marshalSearchCriteria(criteria),
		"options":  marshalSearchOptions(options),
		"uid":      kind == imapserver.NumKindUID,
	}, &response); err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf(
			"C: %s mailbox=%q return=(%s) criteria=%s -> S: %s",
			commandName,
			session.mailbox,
			optionsSummary,
			criteriaSummary,
			describeIMAPReply("", err),
		)
		return nil, err
	}

	var (
		numbers    imap.NumSet
		validCount uint32
		minNum     uint32
		maxNum     uint32
	)
	recordNum := func(number uint32) {
		if validCount == 0 || number < minNum {
			minNum = number
		}
		if number > maxNum {
			maxNum = number
		}
		validCount++
	}
	if kind == imapserver.NumKindUID {
		set := make(imap.UIDSet, 0, len(response.Numbers))
		for _, number := range response.Numbers {
			if number > 0 {
				set.AddNum(imap.UID(number))
				recordNum(number)
			}
		}
		numbers = set
	} else {
		set := make(imap.SeqSet, 0, len(response.Numbers))
		for _, number := range response.Numbers {
			if number > 0 {
				set.AddNum(number)
				recordNum(number)
			}
		}
		numbers = set
	}
	count := response.Count
	if count == 0 && validCount > 0 {
		count = validCount
	}
	minResult := response.Min
	if minResult == 0 && validCount > 0 {
		minResult = minNum
	}
	maxResult := response.Max
	if maxResult == 0 && validCount > 0 {
		maxResult = maxNum
	}
	session.logf(
		"C: %s mailbox=%q return=(%s) criteria=%s -> S: OK %s completed (matches=%d set=%q count=%d min=%d max=%d)",
		commandName,
		session.mailbox,
		optionsSummary,
		criteriaSummary,
		commandName,
		validCount,
		numbers.String(),
		count,
		minResult,
		maxResult,
	)
	return &imap.SearchData{
		All:    numbers,
		Min:    minResult,
		Max:    maxResult,
		Count:  count,
		ModSeq: response.ModSeq,
	}, nil
}

// Fetch writes the requested message fields and body sections to the IMAP client.
func (session *Session) Fetch(writer *imapserver.FetchWriter, numberSet imap.NumSet, options *imap.FetchOptions) error {
	_, uidSet := numberSet.(imap.UIDSet)
	commandName := "FETCH"
	if uidSet {
		commandName = "UID FETCH"
	}
	itemsSummary := describeFetchOptions(options)

	var response fetchResponse
	if err := session.execute("FETCH", map[string]any{
		"mailbox":    session.mailbox,
		"number_set": numberSet.String(),
		"uid":        uidSet,
		"options":    marshalFetchOptions(options),
	}, &response); err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf(
			"C: %s %s (%s) [mailbox=%q] -> S: %s",
			commandName,
			numberSet.String(),
			itemsSummary,
			session.mailbox,
			describeIMAPReply("", err),
		)
		return err
	}
	for index, message := range response.Messages {
		if message.SequenceNumber == 0 {
			message.SequenceNumber = uint32(index + 1)
		}
		if err := writeMessage(writer, message, options); err != nil {
			session.logf(
				"C: %s %s (%s) [mailbox=%q] -> S: write error (%v)",
				commandName,
				numberSet.String(),
				itemsSummary,
				session.mailbox,
				err,
			)
			return err
		}
	}
	session.logf(
		"C: %s %s (%s) [mailbox=%q] -> S: OK %s completed (%d messages)",
		commandName,
		numberSet.String(),
		itemsSummary,
		session.mailbox,
		commandName,
		len(response.Messages),
	)
	return nil
}

// Store forwards message flag changes to the subscriber and emits untagged FETCH
// flag updates when the client did not request .SILENT mode (RFC 3501 §6.4.6).
func (session *Session) Store(writer *imapserver.FetchWriter, numberSet imap.NumSet, flags *imap.StoreFlags, options *imap.StoreOptions) error {
	_, uidSet := numberSet.(imap.UIDSet)
	commandName := "STORE"
	if uidSet {
		commandName = "UID STORE"
	}
	opName := storeOperationName(flags.Op)

	if session.readOnly {
		err := readOnlyError()
		session.logf("C: %s %s %s %v -> S: %s", commandName, numberSet.String(), opName, flags.Flags, describeIMAPReply("", err))
		return err
	}
	if err := session.execute("STORE", map[string]any{
		"mailbox":         session.mailbox,
		"number_set":      numberSet.String(),
		"uid":             uidSet,
		"operation":       opName,
		"silent":          flags.Silent,
		"flags":           flags.Flags,
		"unchanged_since": options.UnchangedSince,
	}, nil); err != nil {
		session.logf("C: %s %s %s %v -> S: %s", commandName, numberSet.String(), opName, flags.Flags, describeIMAPReply("", err))
		return err
	}
	if flags.Silent || writer == nil {
		session.logf("C: %s %s %s.SILENT %v -> S: OK %s completed", commandName, numberSet.String(), opName, flags.Flags, commandName)
		return nil
	}

	fetchOptions := &imap.FetchOptions{
		Flags: true,
		UID:   uidSet,
	}
	var updated fetchResponse
	if err := session.execute("FETCH", map[string]any{
		"mailbox":    session.mailbox,
		"number_set": numberSet.String(),
		"uid":        uidSet,
		"options":    marshalFetchOptions(fetchOptions),
	}, &updated); err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf("C: %s %s %s %v -> S: %s", commandName, numberSet.String(), opName, flags.Flags, describeIMAPReply("", err))
		return err
	}
	for index, message := range updated.Messages {
		if message.SequenceNumber == 0 {
			message.SequenceNumber = uint32(index + 1)
		}
		if err := writeMessage(writer, message, fetchOptions); err != nil {
			return err
		}
	}
	session.logf(
		"C: %s %s %s %v [mailbox=%q] -> S: OK %s completed (%d flag updates)",
		commandName,
		numberSet.String(),
		opName,
		flags.Flags,
		session.mailbox,
		commandName,
		len(updated.Messages),
	)
	return nil
}

// Copy asks the subscriber to copy messages and returns the destination UID mapping when available.
func (session *Session) Copy(numberSet imap.NumSet, destination string) (*imap.CopyData, error) {
	_, uidSet := numberSet.(imap.UIDSet)
	commandName := "COPY"
	if uidSet {
		commandName = "UID COPY"
	}
	var response copyResponse
	err := session.execute("COPY", map[string]any{
		"mailbox":     session.mailbox,
		"destination": destination,
		"number_set":  numberSet.String(),
		"uid":         uidSet,
	}, &response)
	if err != nil && !errors.Is(err, backend.ErrMissingData) {
		session.logf("C: %s %s %q -> S: %s", commandName, numberSet.String(), destination, describeIMAPReply("", err))
		return nil, err
	}
	if response.UIDValidity == 0 || len(response.SourceUIDs) == 0 || len(response.DestUIDs) == 0 {
		session.logf("C: %s %s %q -> S: OK %s completed", commandName, numberSet.String(), destination, commandName)
		return nil, nil
	}
	data := &imap.CopyData{UIDValidity: response.UIDValidity}
	for _, uid := range response.SourceUIDs {
		if uid > 0 {
			data.SourceUIDs.AddNum(imap.UID(uid))
		}
	}
	for _, uid := range response.DestUIDs {
		if uid > 0 {
			data.DestUIDs.AddNum(imap.UID(uid))
		}
	}
	if len(data.SourceUIDs) == 0 || len(data.DestUIDs) == 0 {
		session.logf("C: %s %s %q -> S: OK %s completed", commandName, numberSet.String(), destination, commandName)
		return nil, nil
	}
	session.logf(
		"C: %s %s %q -> S: OK [COPYUID %d %s %s] %s completed",
		commandName,
		numberSet.String(),
		destination,
		data.UIDValidity,
		data.SourceUIDs.String(),
		data.DestUIDs.String(),
		commandName,
	)
	return data, nil
}

// execute delegates a mailbox operation using the session context.
func (session *Session) execute(operation string, input, output any) error {
	return session.executeContext(session.ctx, operation, input, output)
}

// executeContext validates session routing and calls the selected subscriber,
// mapping application-level rejections to protocol-compliant IMAP NO responses.
func (session *Session) executeContext(ctx context.Context, operation string, input, output any) error {
	if session.subscription == nil {
		return fmt.Errorf("IMAP session is not authenticated")
	}
	if session.subscription.MailboxURL == "" {
		return fmt.Errorf("mailbox URL is not configured for subscription %q", session.subscription.ID)
	}
	err := session.service.Execute(ctx, session.subscription.MailboxURL, protocol, session.email, operation, input, output)
	if err == nil {
		return nil
	}
	var opErr *backend.OperationError
	if errors.As(err, &opErr) {
		return mapOperationError(operation, opErr.Message)
	}
	return err
}

// readOnlyError builds an RFC 3501 READ-ONLY rejection response.
func readOnlyError() error {
	return &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: imap.ResponseCodeNoPerm,
		Text: "Mailbox is opened read-only",
	}
}

// mapOperationError translates a subscriber application error into an IMAP NO response
// with appropriate RFC 5530 response codes (such as TRYCREATE, ALREADYEXISTS, NONEXISTENT).
func mapOperationError(operation, message string) *imap.Error {
	lower := strings.ToLower(message)
	var code imap.ResponseCode
	switch {
	case (operation == "APPEND" || operation == "COPY") &&
		(strings.Contains(lower, "no such mailbox") ||
			strings.Contains(lower, "not found") ||
			strings.Contains(lower, "does not exist") ||
			strings.Contains(lower, "nonexistent") ||
			strings.Contains(lower, "trycreate")):
		code = imap.ResponseCodeTryCreate
	case (operation == "CREATE" || operation == "RENAME") &&
		strings.Contains(lower, "already exists"):
		code = imap.ResponseCodeAlreadyExists
	case strings.Contains(lower, "no such mailbox") ||
		strings.Contains(lower, "mailbox not found") ||
		strings.Contains(lower, "does not exist") ||
		strings.Contains(lower, "nonexistent"):
		code = imap.ResponseCodeNonExistent
	case strings.Contains(lower, "read-only") || strings.Contains(lower, "readonly"):
		code = imap.ResponseCodeNoPerm
	case strings.Contains(lower, "quota"):
		code = imap.ResponseCodeOverQuota
	}
	return &imap.Error{
		Type: imap.StatusResponseTypeNo,
		Code: code,
		Text: sanitizeIMAPText(message, "Mailbox operation rejected"),
	}
}

// sanitizeIMAPText strips control characters from subscriber error strings for safe IMAP output.
func sanitizeIMAPText(message, fallback string) string {
	var cleaned strings.Builder
	for _, r := range strings.TrimSpace(message) {
		if r == '\r' || r == '\n' || r < 32 || r == 127 {
			cleaned.WriteByte(' ')
			continue
		}
		cleaned.WriteRune(r)
		if cleaned.Len() >= 240 {
			break
		}
	}
	result := strings.Join(strings.Fields(cleaned.String()), " ")
	if result == "" {
		return fallback
	}
	return result
}

// isClosed reports whether channel has already been closed.
func isClosed(channel <-chan struct{}) bool {
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

// isUnsupportedPollError reports whether a subscriber rejected POLL as unimplemented so IDLE stays open.
func isUnsupportedPollError(err error) bool {
	var imapErr *imap.Error
	if errors.As(err, &imapErr) {
		return true
	}
	var serviceErr *backend.ServiceError
	if errors.As(err, &serviceErr) {
		switch serviceErr.StatusCode {
		case 400, 404, 405, 501:
			return true
		}
	}
	return false
}

var _ imapserver.Session = (*Session)(nil)
var _ imapserver.SessionAppendLimit = (*Session)(nil)
var _ Service = (*backend.Client)(nil)

// storeOperationName maps go-imap's flag operation to the subscriber contract.
func storeOperationName(operation imap.StoreFlagsOp) string {
	switch operation {
	case imap.StoreFlagsSet:
		return "set"
	case imap.StoreFlagsAdd:
		return "add"
	case imap.StoreFlagsDel:
		return "delete"
	default:
		return "unknown"
	}
}
