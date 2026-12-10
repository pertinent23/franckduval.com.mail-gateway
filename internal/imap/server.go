package imapserver

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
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
		TLSConfig: tlsConfig,
		NewSession: func(conn *imapserver.Conn) (imapserver.Session, *imapserver.GreetingData, error) {
			ctx, cancel := context.WithCancel(context.Background())
			return &Session{
				ctx:      ctx,
				cancel:   cancel,
				registry: subscriptions,
				service:  service,
			}, nil, nil
		},
	})
}

// Close cancels pending backend requests when the IMAP connection ends.
func (session *Session) Close() error {
	session.cancel()
	return nil
}

// Login authenticates the user through the matching subscription's auth endpoint.
func (session *Session) Login(username, password string) error {
	subscription, err := session.registry.Match(username)
	if err != nil || subscription.AuthURL == "" {
		return imapserver.ErrAuthFailed
	}
	if err := session.service.Authenticate(session.ctx, subscription.AuthURL, protocol, username, username, password); err != nil {
		if errors.Is(err, backend.ErrUnauthorized) {
			return imapserver.ErrAuthFailed
		}
		return fmt.Errorf("authentication service unavailable: %w", err)
	}
	session.email = username
	session.subscription = subscription
	return nil
}

// Select selects a mailbox and returns its subscriber-provided status.
func (session *Session) Select(mailbox string, options *imap.SelectOptions) (*imap.SelectData, error) {
	var response selectResponse
	if err := session.execute("SELECT", map[string]any{
		"mailbox":   mailbox,
		"read_only": options.ReadOnly,
	}, &response); err != nil {
		return nil, err
	}
	session.mailbox = mailbox
	return &imap.SelectData{
		Flags:             response.Flags,
		PermanentFlags:    response.PermanentFlags,
		NumMessages:       response.NumMessages,
		FirstUnseenSeqNum: response.FirstUnseenSeqNum,
		NumRecent:         response.NumRecent,
		UIDNext:           response.UIDNext,
		UIDValidity:       response.UIDValidity,
		ReadOnly:          response.ReadOnly,
	}, nil
}

// Create asks the subscriber to create a mailbox.
func (session *Session) Create(mailbox string, options *imap.CreateOptions) error {
	return session.execute("CREATE", map[string]any{"mailbox": mailbox}, nil)
}

// Delete asks the subscriber to delete a mailbox.
func (session *Session) Delete(mailbox string) error {
	return session.execute("DELETE", map[string]any{"mailbox": mailbox}, nil)
}

// Rename asks the subscriber to rename a mailbox.
func (session *Session) Rename(mailbox, newName string, options *imap.RenameOptions) error {
	return session.execute("RENAME", map[string]any{"mailbox": mailbox, "new_name": newName}, nil)
}

// Subscribe asks the subscriber to subscribe the current user to a mailbox.
func (session *Session) Subscribe(mailbox string) error {
	return session.execute("SUBSCRIBE", map[string]any{"mailbox": mailbox}, nil)
}

// Unsubscribe asks the subscriber to remove the current user's mailbox subscription.
func (session *Session) Unsubscribe(mailbox string) error {
	return session.execute("UNSUBSCRIBE", map[string]any{"mailbox": mailbox}, nil)
}

// List streams the subscriber's matching mailboxes to the IMAP client.
func (session *Session) List(writer *imapserver.ListWriter, reference string, patterns []string, options *imap.ListOptions) error {
	var response listResponse
	if err := session.execute("LIST", map[string]any{
		"reference": reference,
		"patterns":  patterns,
		"options":   marshalListOptions(options),
	}, &response); err != nil {
		return err
	}
	for _, mailbox := range response.Mailboxes {
		var delimiter rune
		if len(mailbox.Delimiter) > 0 {
			delimiter = []rune(mailbox.Delimiter)[0]
		}
		if err := writer.WriteList(&imap.ListData{
			Attrs:   mailbox.Attributes,
			Delim:   delimiter,
			Mailbox: mailbox.Name,
			Status:  mailbox.Status.toIMAP(),
		}); err != nil {
			return err
		}
	}
	return nil
}

// Status returns the requested status fields for a mailbox.
func (session *Session) Status(mailbox string, options *imap.StatusOptions) (*imap.StatusData, error) {
	var response statusData
	if err := session.execute("STATUS", map[string]any{
		"mailbox": mailbox,
		"options": marshalStatusOptions(options),
	}, &response); err != nil {
		return nil, err
	}
	result := response.toIMAP()
	result.Mailbox = mailbox
	return result, nil
}

// Append forwards a bounded RFC 5322 message to the selected subscriber mailbox.
func (session *Session) Append(mailbox string, reader imap.LiteralReader, options *imap.AppendOptions) (*imap.AppendData, error) {
	message, err := io.ReadAll(io.LimitReader(reader, appendMaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read appended message: %w", err)
	}
	if len(message) > appendMaxBytes {
		return nil, fmt.Errorf("appended message exceeds %d bytes", appendMaxBytes)
	}

	var response appendResponse
	err = session.execute("APPEND", map[string]any{
		"mailbox":       mailbox,
		"flags":         options.Flags,
		"internal_date": options.Time,
		"raw_message":   message,
	}, &response)
	if err != nil {
		return nil, err
	}
	return &imap.AppendData{UIDValidity: response.UIDValidity, UID: response.UID}, nil
}

// Poll requests and writes mailbox changes for the selected mailbox.
func (session *Session) Poll(writer *imapserver.UpdateWriter, allowExpunge bool) error {
	return session.poll(session.ctx, writer, allowExpunge)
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
		return err
	}
	return writeUpdates(writer, response.Updates)
}

// Idle polls for mailbox changes until the client ends IDLE or the session closes.
func (session *Session) Idle(writer *imapserver.UpdateWriter, stop <-chan struct{}) error {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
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
			if err != nil && !cancelled {
				return err
			}
		}
	}
}

// Unselect clears the selected mailbox without closing the IMAP session.
func (session *Session) Unselect() error {
	session.mailbox = ""
	return nil
}

// Expunge removes messages selected for deletion and reports their sequence numbers.
func (session *Session) Expunge(writer *imapserver.ExpungeWriter, uids *imap.UIDSet) error {
	var response expungeResponse
	var uidSet string
	if uids != nil {
		uidSet = uids.String()
	}
	if err := session.execute("EXPUNGE", map[string]any{
		"mailbox": session.mailbox,
		"uids":    uidSet,
	}, &response); err != nil {
		return err
	}
	for _, sequenceNumber := range response.SequenceNumbers {
		if err := writer.WriteExpunge(sequenceNumber); err != nil {
			return err
		}
	}
	return nil
}

// Search converts the subscriber's search response to the IMAP result model.
func (session *Session) Search(kind imapserver.NumKind, criteria *imap.SearchCriteria, options *imap.SearchOptions) (*imap.SearchData, error) {
	var response searchResponse
	if err := session.execute("SEARCH", map[string]any{
		"mailbox":  session.mailbox,
		"criteria": marshalSearchCriteria(criteria),
		"options":  marshalSearchOptions(options),
		"uid":      kind == imapserver.NumKindUID,
	}, &response); err != nil {
		return nil, err
	}

	var numbers imap.NumSet
	if kind == imapserver.NumKindUID {
		set := make(imap.UIDSet, 0, len(response.Numbers))
		for _, number := range response.Numbers {
			set.AddNum(imap.UID(number))
		}
		numbers = set
	} else {
		set := make(imap.SeqSet, 0, len(response.Numbers))
		set.AddNum(response.Numbers...)
		numbers = set
	}
	return &imap.SearchData{
		All:    numbers,
		Min:    response.Min,
		Max:    response.Max,
		Count:  response.Count,
		ModSeq: response.ModSeq,
	}, nil
}

// Fetch writes the requested message fields and body sections to the IMAP client.
func (session *Session) Fetch(writer *imapserver.FetchWriter, numberSet imap.NumSet, options *imap.FetchOptions) error {
	var response fetchResponse
	if err := session.execute("FETCH", map[string]any{
		"mailbox":    session.mailbox,
		"number_set": numberSet.String(),
		"uid":        options.UID,
		"options":    marshalFetchOptions(options),
	}, &response); err != nil {
		return err
	}
	for _, message := range response.Messages {
		if err := writeMessage(writer, message, options); err != nil {
			return err
		}
	}
	return nil
}

// Store forwards message flag changes to the subscriber.
func (session *Session) Store(writer *imapserver.FetchWriter, numberSet imap.NumSet, flags *imap.StoreFlags, options *imap.StoreOptions) error {
	_, uidSet := numberSet.(imap.UIDSet)
	return session.execute("STORE", map[string]any{
		"mailbox":         session.mailbox,
		"number_set":      numberSet.String(),
		"uid":             uidSet,
		"operation":       storeOperationName(flags.Op),
		"silent":          flags.Silent,
		"flags":           flags.Flags,
		"unchanged_since": options.UnchangedSince,
	}, nil)
}

// Copy asks the subscriber to copy messages and returns the destination UID mapping.
func (session *Session) Copy(numberSet imap.NumSet, destination string) (*imap.CopyData, error) {
	var response copyResponse
	err := session.execute("COPY", map[string]any{
		"mailbox":     session.mailbox,
		"destination": destination,
		"number_set":  numberSet.String(),
	}, &response)
	if err != nil {
		return nil, err
	}
	data := &imap.CopyData{UIDValidity: response.UIDValidity}
	for _, uid := range response.SourceUIDs {
		data.SourceUIDs.AddNum(imap.UID(uid))
	}
	for _, uid := range response.DestUIDs {
		data.DestUIDs.AddNum(imap.UID(uid))
	}
	return data, nil
}

// execute delegates a mailbox operation using the session context.
func (session *Session) execute(operation string, input, output any) error {
	return session.executeContext(session.ctx, operation, input, output)
}

// executeContext validates session routing and calls the selected subscriber.
func (session *Session) executeContext(ctx context.Context, operation string, input, output any) error {
	if session.subscription == nil {
		return fmt.Errorf("IMAP session is not authenticated")
	}
	if session.subscription.MailboxURL == "" {
		return fmt.Errorf("mailbox URL is not configured for subscription %q", session.subscription.ID)
	}
	return session.service.Execute(ctx, session.subscription.MailboxURL, protocol, session.email, operation, input, output)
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

var _ imapserver.Session = (*Session)(nil)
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
