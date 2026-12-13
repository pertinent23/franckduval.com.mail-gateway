package smtpserver

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"

	"github.com/emersion/go-smtp"
	"github.com/pertinent23/franckduval.com.mail-gateway/internal/backend"
	"golang.org/x/net/idna"
)

const submissionProtocol = "smtp"

// isValidEnvelopeRecipient checks that an SMTP RCPT TO envelope address has one local-part and domain.
func isValidEnvelopeRecipient(address string) bool {
	if address == "" || strings.ContainsAny(address, " \t\r\n\x00") {
		return false
	}
	at := strings.LastIndexByte(address, '@')
	return at > 0 && at < len(address)-1 && !strings.Contains(address[:at], "@")
}

// sameEmailAddress compares two email addresses case-insensitively with IDNA domain equivalence.
func sameEmailAddress(left, right string) bool {
	if strings.EqualFold(left, right) {
		return true
	}
	leftLocal, leftDomain, leftOK := splitNormalizedEmail(left)
	rightLocal, rightDomain, rightOK := splitNormalizedEmail(right)
	return leftOK && rightOK && strings.EqualFold(leftLocal, rightLocal) && leftDomain == rightDomain
}

// splitNormalizedEmail separates an email address into its local-part and canonical ASCII domain.
func splitNormalizedEmail(address string) (string, string, bool) {
	at := strings.LastIndexByte(address, '@')
	if at <= 0 || at >= len(address)-1 {
		return "", "", false
	}
	local := address[:at]
	rawDomain := strings.ToLower(strings.TrimSuffix(address[at+1:], "."))
	if rawDomain == "" {
		return "", "", false
	}
	if asciiDomain, err := idna.Lookup.ToASCII(rawDomain); err == nil && asciiDomain != "" {
		return local, strings.ToLower(asciiDomain), true
	}
	return local, rawDomain, true
}

// computeSubmissionID builds a deterministic identifier for outbound retry deduplication.
func computeSubmissionID(sender string, recipients []string, raw []byte) string {
	digest := sha256.New()
	_, _ = io.WriteString(digest, canonicalEmailKey(sender))
	for _, recipient := range recipients {
		_, _ = io.WriteString(digest, "\x00"+canonicalEmailKey(recipient))
	}
	_, _ = digest.Write([]byte{0})
	_, _ = digest.Write(raw)
	return hex.EncodeToString(digest.Sum(nil)[:16])
}

// canonicalEmailKey normalizes an address for deterministic hashing across IDNA/case variants.
func canonicalEmailKey(address string) string {
	if local, domain, ok := splitNormalizedEmail(address); ok {
		return strings.ToLower(local) + "@" + domain
	}
	return strings.ToLower(address)
}

var _ smtp.AuthSession = (*SubmissionSession)(nil)
var _ SubmissionClient = (*backend.Client)(nil)
