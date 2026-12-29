package smtp

import (
	"net/netip"
	"strconv"
	"strings"
	"unicode/utf8"
)

// validAuthParam checks the AUTH parameter of MAIL (RFC 4954, section 8).
// The server discards this identity. Its syntax allows quoted local parts
// and address literals even when the envelope policy excludes them.
func validAuthParam(value string) bool {
	s, ok := decodeXtext(value)
	if !ok || s == "" || !utf8.ValidString(s) {
		return false
	}
	if s == "<>" {
		return true
	}
	if s[0] == '"' {
		// An @ inside the quotes is part of the local name.
		for i := 1; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
				if i == len(s) || s[i] > '~' {
					return false
				}
			case '"':
				return i+1 < len(s) && s[i+1] == '@' && authDomain(s[i+2:])
			}
		}
		return false
	}
	local, host, ok := strings.Cut(s, "@")
	return ok && validDotString(local) && authDomain(host)
}

// The wire form permits printable ASCII except space, '=' and the '+'
// introducing a hex pair. A decoded space is legal inside quotes.
func decodeXtext(value string) (string, bool) {
	var b strings.Builder
	b.Grow(len(value))
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c == '+' {
			if i+2 >= len(value) {
				return "", false
			}
			n, err := strconv.ParseUint(value[i+1:i+3], 16, 8)
			if err != nil || n < ' ' || n == 0x7f {
				return "", false
			}
			c = byte(n)
			i += 2
		} else if c < '!' || c > '~' || c == '=' {
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

func authDomain(host string) bool {
	if !strings.HasPrefix(host, "[") {
		return mailboxDomain(host) != ""
	}
	literal, ok := strings.CutSuffix(host[1:], "]")
	if !ok {
		return false
	}
	if tag, value, tagged := strings.Cut(literal, ":"); tagged {
		ip, err := netip.ParseAddr(value)
		return strings.EqualFold(tag, "IPv6") && err == nil && ip.Is6() && ip.Zone() == ""
	}
	// RFC 5321 allows one to three decimal digits per IPv4 octet.
	octets := strings.Split(literal, ".")
	if len(octets) != 4 {
		return false
	}
	for _, octet := range octets {
		if _, err := strconv.ParseUint(octet, 10, 8); err != nil || len(octet) > 3 {
			return false
		}
	}
	return true
}
