package smtp

import (
	"bytes"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// ErrSMTPUTF8Required means the next hop did not offer the international
// transport required by the envelope or message. No mail was submitted.
var ErrSMTPUTF8Required = errors.New("smtp: SMTPUTF8 required")

// Err8BitMIMERequired means the next hop did not advertise 8BITMIME
// and the message contains non-ASCII octets. No mail was submitted.
var Err8BitMIMERequired = errors.New("smtp: 8BITMIME required")

// ErrInvalidUTF8 indicates non-UTF-8 octets in a message header.
var ErrInvalidUTF8 = errors.New("smtp: invalid UTF-8 header")

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// Mailbox converts a dot-string mailbox domain to its ASCII DNS form.
// It preserves every octet of the local part, including case and Unicode
// normalization. It rejects quoted strings, literals, invisible formatting
// controls and overlong paths. The empty result means invalid input.
func Mailbox(address string) string {
	if len(address) > 254 || !utf8.ValidString(address) {
		return ""
	}
	local, host, ok := strings.Cut(address, "@")
	if !ok || len(local) > 64 || !validDotString(local) {
		return ""
	}
	host = mailboxDomain(host)
	if host == "" || len(local)+len(host)+1 > 254 {
		return ""
	}
	return local + "@" + host
}

func validDotString(local string) bool {
	if local == "" || local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") {
		return false
	}
	for _, r := range local {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || strings.ContainsRune("()<>[]:;@\\,\"", r) {
			return false
		}
	}
	return true
}

func mailboxDomain(host string) string {
	if !ascii(host) || strings.Contains(strings.ToLower(host), "xn--") {
		for _, r := range host {
			if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
				return ""
			}
		}
		name, err := idna.Registration.ToASCII(strings.ToLower(host))
		if err != nil {
			return ""
		}
		host = name
	}
	if !ValidDomain(host) {
		return ""
	}
	return strings.ToLower(host)
}

// ValidUTF8Address reports whether a mailbox fits the RFC 6531 dot-string
// profile accepted by Mailbox. It accepts ASCII mailboxes as well.
func ValidUTF8Address(address string) bool { return Mailbox(address) != "" }

// RequiresSMTPUTF8 checks the envelope and top-level headers. A Unicode
// domain alone can use ASCII by calling Mailbox first. MIME-aware callers
// should also set Client.RequireSMTPUTF8 for internationalized nested headers.
func RequiresSMTPUTF8(from, to string, raw []byte) bool {
	header, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	return !ascii(from) || !ascii(to) || bytes.IndexFunc(header, func(r rune) bool { return r >= utf8.RuneSelf }) >= 0
}
