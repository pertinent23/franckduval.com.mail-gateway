package imapserver

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync/atomic"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapserver"
)

var imapSessionSeq atomic.Uint64

// nextIMAPSessionID returns a monotonically increasing identifier for IMAP connections.
func nextIMAPSessionID() uint64 {
	return imapSessionSeq.Add(1)
}

// inspectIMAPConn extracts safe remote/local addresses and TLS status from an imapserver.Conn.
func inspectIMAPConn(conn *imapserver.Conn) (remoteAddr, localAddr string, tlsActive bool) {
	if conn == nil {
		return "", "", false
	}
	netConn := conn.NetConn()
	if netConn == nil {
		return "", "", false
	}
	if netConn.RemoteAddr() != nil {
		remoteAddr = netConn.RemoteAddr().String()
	}
	if netConn.LocalAddr() != nil {
		localAddr = netConn.LocalAddr().String()
	}
	_, tlsActive = netConn.(*tls.Conn)
	return remoteAddr, localAddr, tlsActive
}

// prefix returns the connection-scoped log prefix for this IMAP session.
func (session *Session) prefix() string {
	switch {
	case session.id > 0 && session.remoteAddr != "":
		return fmt.Sprintf("[IMAP #%d %s]", session.id, session.remoteAddr)
	case session.id > 0:
		return fmt.Sprintf("[IMAP #%d]", session.id)
	default:
		return "[IMAP]"
	}
}

// isTLS reports whether the underlying IMAP transport is currently encrypted with TLS.
func (session *Session) isTLS() bool {
	_, _, tlsActive := inspectIMAPConn(session.conn)
	return tlsActive
}

// logf writes one structured IMAP protocol log entry.
func (session *Session) logf(format string, args ...any) {
	log.Printf(session.prefix()+" "+format, args...)
}

// describeIMAPReply formats an IMAP command completion status or protocol error for logs.
func describeIMAPReply(okText string, err error) string {
	if err == nil {
		return "OK " + okText
	}
	if errors.Is(err, imapserver.ErrAuthFailed) {
		return "NO [AUTHENTICATIONFAILED] Authentication failed"
	}
	var imapErr *imap.Error
	if errors.As(err, &imapErr) {
		if imapErr.Code != "" {
			return fmt.Sprintf("%s [%s] %s", imapErr.Type, imapErr.Code, imapErr.Text)
		}
		return fmt.Sprintf("%s %s", imapErr.Type, imapErr.Text)
	}
	return fmt.Sprintf("NO [SERVERBUG] Internal server error (%v)", err)
}

// describeStatusOptions summarizes the requested IMAP STATUS attributes.
func describeStatusOptions(options *imap.StatusOptions) string {
	if options == nil {
		return ""
	}
	var items []string
	if options.NumMessages {
		items = append(items, "MESSAGES")
	}
	if options.NumRecent {
		items = append(items, "RECENT")
	}
	if options.UIDNext {
		items = append(items, "UIDNEXT")
	}
	if options.UIDValidity {
		items = append(items, "UIDVALIDITY")
	}
	if options.NumUnseen {
		items = append(items, "UNSEEN")
	}
	if options.NumDeleted {
		items = append(items, "DELETED")
	}
	if options.Size {
		items = append(items, "SIZE")
	}
	if options.AppendLimit {
		items = append(items, "APPENDLIMIT")
	}
	if options.DeletedStorage {
		items = append(items, "DELETED-STORAGE")
	}
	return strings.Join(items, " ")
}

// describeFetchOptions summarizes the requested IMAP FETCH items and body sections.
func describeFetchOptions(options *imap.FetchOptions) string {
	if options == nil {
		return ""
	}
	var items []string
	if options.UID {
		items = append(items, "UID")
	}
	if options.Flags {
		items = append(items, "FLAGS")
	}
	if options.InternalDate {
		items = append(items, "INTERNALDATE")
	}
	if options.RFC822Size {
		items = append(items, "RFC822.SIZE")
	}
	if options.Envelope {
		items = append(items, "ENVELOPE")
	}
	if options.BodyStructure != nil {
		if options.BodyStructure.Extended {
			items = append(items, "BODYSTRUCTURE")
		} else {
			items = append(items, "BODY")
		}
	}
	for _, section := range options.BodySection {
		name := "BODY"
		if section.Peek {
			name = "BODY.PEEK"
		}
		spec := string(section.Specifier)
		if len(section.HeaderFields) > 0 {
			spec += ".FIELDS(" + strings.Join(section.HeaderFields, " ") + ")"
		} else if len(section.HeaderFieldsNot) > 0 {
			spec += ".FIELDS.NOT(" + strings.Join(section.HeaderFieldsNot, " ") + ")"
		}
		items = append(items, fmt.Sprintf("%s[%v%s]", name, section.Part, spec))
	}
	for _, section := range options.BinarySection {
		name := "BINARY"
		if section.Peek {
			name = "BINARY.PEEK"
		}
		items = append(items, fmt.Sprintf("%s[%v]", name, section.Part))
	}
	for _, section := range options.BinarySectionSize {
		items = append(items, fmt.Sprintf("BINARY.SIZE[%v]", section.Part))
	}
	return strings.Join(items, " ")
}

// describeSearchCriteria formats search criteria as compact JSON for readable diagnostics.
func describeSearchCriteria(criteria *imap.SearchCriteria) string {
	encoded, err := json.Marshal(marshalSearchCriteria(criteria))
	if err != nil {
		return "{}"
	}
	return string(encoded)
}

// describeSearchOptions summarizes requested ESEARCH return modifiers.
func describeSearchOptions(options *imap.SearchOptions) string {
	if options == nil {
		return "ALL"
	}
	var flags []string
	if options.ReturnAll {
		flags = append(flags, "ALL")
	}
	if options.ReturnCount {
		flags = append(flags, "COUNT")
	}
	if options.ReturnMin {
		flags = append(flags, "MIN")
	}
	if options.ReturnMax {
		flags = append(flags, "MAX")
	}
	if options.ReturnSave {
		flags = append(flags, "SAVE")
	}
	if len(flags) == 0 {
		return "ALL"
	}
	return strings.Join(flags, " ")
}
