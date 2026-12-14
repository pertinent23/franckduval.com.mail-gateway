package smtpserver

import (
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/emersion/go-smtp"
)

var (
	inboundSessionSeq    atomic.Uint64
	submissionSessionSeq atomic.Uint64
)

// nextInboundSessionID returns a monotonically increasing identifier for inbound SMTP sessions.
func nextInboundSessionID() uint64 {
	return inboundSessionSeq.Add(1)
}

// nextSubmissionSessionID returns a monotonically increasing identifier for submission sessions.
func nextSubmissionSessionID() uint64 {
	return submissionSessionSeq.Add(1)
}

// inspectSMTPConn extracts safe connection metadata from a go-smtp Conn when available.
func inspectSMTPConn(conn *smtp.Conn) (remoteAddr, localAddr, helo string, tlsActive bool) {
	if conn == nil {
		return "", "", "", false
	}
	helo = conn.Hostname()
	_, tlsActive = conn.TLSConnectionState()
	if netConn := conn.Conn(); netConn != nil {
		if netConn.RemoteAddr() != nil {
			remoteAddr = netConn.RemoteAddr().String()
		}
		if netConn.LocalAddr() != nil {
			localAddr = netConn.LocalAddr().String()
		}
	}
	return remoteAddr, localAddr, helo, tlsActive
}

// formatSMTPPrefix builds a log prefix containing protocol role, session number, and peer address.
func formatSMTPPrefix(role string, id uint64, remoteAddr string) string {
	switch {
	case id > 0 && remoteAddr != "":
		return fmt.Sprintf("[%s #%d %s]", role, id, remoteAddr)
	case id > 0:
		return fmt.Sprintf("[%s #%d]", role, id)
	default:
		return fmt.Sprintf("[%s]", role)
	}
}

// describeSMTPStatus formats an SMTP session error into the exact wire status sent by go-smtp.
func describeSMTPStatus(defaultCode int, err error) string {
	if err == nil {
		return "250 2.0.0 OK"
	}
	if errors.Is(err, smtp.ErrAuthRequired) {
		return "530 5.7.0 Authentication required"
	}
	if errors.Is(err, smtp.ErrAuthFailed) {
		return "535 5.7.8 Authentication credentials invalid"
	}
	if errors.Is(err, smtp.ErrAuthUnknownMechanism) {
		return "504 5.7.4 Unknown authentication mechanism"
	}
	var smtpErr *smtp.SMTPError
	if errors.As(err, &smtpErr) {
		return fmt.Sprintf(
			"%d %d.%d.%d %s",
			smtpErr.Code,
			smtpErr.EnhancedCode[0],
			smtpErr.EnhancedCode[1],
			smtpErr.EnhancedCode[2],
			smtpErr.Message,
		)
	}
	return fmt.Sprintf("%d %s", defaultCode, err.Error())
}
