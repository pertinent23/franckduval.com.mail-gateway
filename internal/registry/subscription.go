package registry

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"

	"golang.org/x/net/idna"
)

// Subscription routes matching email addresses to subscriber APIs.
type Subscription struct {
	ID          string `json:"id"`
	Pattern     string `json:"pattern"`
	InboundURL  string `json:"inbound_url"`
	OutboundURL string `json:"outbound_url,omitempty"`
	AuthURL     string `json:"auth_url"`
	MailboxURL  string `json:"mailbox_url"`
	regex       *regexp.Regexp
}

// compile validates the subscription fields and caches its compiled pattern.
func compile(subscription *Subscription) error {
	if subscription == nil {
		return errors.New("subscription is required")
	}
	if subscription.ID == "" {
		return errors.New("subscription ID is required")
	}
	if subscription.Pattern == "" {
		return errors.New("subscription pattern is required")
	}

	compiled, err := regexp.Compile(subscription.Pattern)
	if err != nil {
		return fmt.Errorf("compile subscription pattern: %w", err)
	}
	subscription.regex = compiled
	return nil
}

// EmailDomainFromPattern returns the fixed email domain encoded at the end of a
// subscription pattern, when the pattern has an unambiguous literal suffix.
func EmailDomainFromPattern(pattern string) (string, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return "", fmt.Errorf("parse subscription pattern: %w", err)
	}
	for parsed.Op == syntax.OpCapture && len(parsed.Sub) == 1 {
		parsed = parsed.Sub[0]
	}
	if parsed.Op != syntax.OpConcat || len(parsed.Sub) < 3 ||
		!isStartAnchor(parsed.Sub[0].Op) ||
		!isEndAnchor(parsed.Sub[len(parsed.Sub)-1].Op) {
		return "", errors.New("subscription pattern must be anchored and end with a literal email domain")
	}

	var suffix strings.Builder
	for index := len(parsed.Sub) - 2; index > 0; index-- {
		part := parsed.Sub[index]
		if part.Op != syntax.OpLiteral {
			break
		}
		for characterIndex := len(part.Rune) - 1; characterIndex >= 0; characterIndex-- {
			suffix.WriteRune(part.Rune[characterIndex])
		}
	}

	literalSuffix := reverseRunes(suffix.String())
	at := strings.LastIndexByte(literalSuffix, '@')
	if at < 0 || strings.Contains(literalSuffix[at+1:], "@") {
		return "", errors.New("subscription pattern must end with one literal @domain suffix")
	}

	domain, err := idna.Lookup.ToASCII(literalSuffix[at+1:])
	if err != nil {
		return "", fmt.Errorf("invalid email domain in subscription pattern: %w", err)
	}
	domain = strings.ToLower(domain)
	if err := validateDNSName(domain); err != nil {
		return "", err
	}
	return domain, nil
}

// isStartAnchor reports whether a regexp operator anchors the start of input.
func isStartAnchor(op syntax.Op) bool {
	return op == syntax.OpBeginText || op == syntax.OpBeginLine
}

// isEndAnchor reports whether a regexp operator anchors the end of input.
func isEndAnchor(op syntax.Op) bool {
	return op == syntax.OpEndText || op == syntax.OpEndLine
}

// emailMatchCandidates returns domain-case-normalized ASCII, Unicode, and raw forms of email
// so RFC 5321 case-insensitive and IDN domains match both ASCII/punycode and Unicode patterns.
func emailMatchCandidates(email string) []string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 || at == len(email)-1 {
		return []string{email}
	}
	local := email[:at]
	rawDomain := strings.TrimSuffix(email[at+1:], ".")
	lowerDomain := strings.ToLower(rawDomain)

	candidates := make([]string, 0, 8)
	appendUnique := func(candidate string) {
		for _, existing := range candidates {
			if existing == candidate {
				return
			}
		}
		candidates = append(candidates, candidate)
	}

	asciiDomain, asciiErr := idna.Lookup.ToASCII(lowerDomain)
	unicodeDomain, unicodeErr := idna.Lookup.ToUnicode(lowerDomain)

	if asciiErr == nil && asciiDomain != "" {
		appendUnique(local + "@" + strings.ToLower(asciiDomain))
	}
	appendUnique(local + "@" + lowerDomain)
	if unicodeErr == nil && unicodeDomain != "" {
		appendUnique(local + "@" + strings.ToLower(unicodeDomain))
	}
	appendUnique(email)

	// Fallback to lowercase local-part so mobile clients auto-capitalizing addresses
	// still match lowercase subscription patterns such as ^[a-z0-9._%+-]+@domain$.
	if lowerLocal := strings.ToLower(local); lowerLocal != local {
		if asciiErr == nil && asciiDomain != "" {
			appendUnique(lowerLocal + "@" + strings.ToLower(asciiDomain))
		}
		appendUnique(lowerLocal + "@" + lowerDomain)
		if unicodeErr == nil && unicodeDomain != "" {
			appendUnique(lowerLocal + "@" + strings.ToLower(unicodeDomain))
		}
	}
	return candidates
}

// reverseRunes reverses a UTF-8 string by Unicode code points.
func reverseRunes(value string) string {
	runes := []rune(value)
	for left, right := 0, len(runes)-1; left < right; left, right = left+1, right-1 {
		runes[left], runes[right] = runes[right], runes[left]
	}
	return string(runes)
}

// validateDNSName checks that domain is a valid multi-label ASCII DNS hostname.
func validateDNSName(domain string) error {
	if len(domain) == 0 || len(domain) > 253 || strings.HasSuffix(domain, ".") || !strings.Contains(domain, ".") {
		return errors.New("email domain in subscription pattern is not a valid DNS name")
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("email domain in subscription pattern is not a valid DNS name")
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') &&
				(character < '0' || character > '9') &&
				character != '-' {
				return errors.New("email domain in subscription pattern is not a valid DNS name")
			}
		}
	}
	return nil
}
