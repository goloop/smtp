// Package smtp implements SMTP transport for message transfer and submission.
// The caller owns authentication, recipient routing, mail policy and durable
// storage. A server will not accept a recipient without a recipient check.
package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Reply describes an SMTP reply, including its optional enhanced status.
type Reply struct {
	Code   int
	Status string
	Text   string
}

func (r Reply) Error() string {
	return fmt.Sprintf("%d %s", r.Code, strings.TrimSpace(r.Status+" "+r.Text))
}

// Reject creates a policy refusal. Only 4xx and 5xx codes are sent as errors.
func Reject(code int, status, text string) error { return &Reply{code, status, text} }

// Envelope describes one transaction. From is empty for a null reverse path.
// Identity is the result of Authenticate, never a claim from a message header.
type Envelope struct {
	Remote   net.Addr
	Hello    string
	TLS      bool
	Identity string
	From     string
	To       []string
}

// Handler processes a connection in order. Callbacks on different connections
// may overlap. Returning nil from Data confirms durable acceptance for every
// successful recipient. A non-Reply error causes a temporary failure.
type Handler struct {
	Connect      func(context.Context, net.Addr) error
	Authenticate func(ctx context.Context, peer net.Addr, username, password string) (string, error)
	Sender       func(context.Context, Envelope) error
	Recipient    func(context.Context, Envelope, string) error
	Data         func(context.Context, Envelope, io.Reader) error
}

// Server is immutable during Serve. Submission requires authentication over
// TLS. A transfer listener never offers AUTH. ImplicitTLS starts inside TLS.
type Server struct {
	Hostname                                   string
	Handler                                    Handler
	TempDir                                    string
	TLSConfig                                  *tls.Config
	Submission, ImplicitTLS                    bool
	MaxBytes                                   int64
	MaxRecipients, MaxConnections, MaxCommands int
	Timeout, DataTimeout, ShutdownTimeout      time.Duration
	// Observe receives the command name (never the argument), code and duration.
	Observe func(command string, code int, elapsed time.Duration)
}

const (
	DefaultMaxBytes      = 25 << 20
	DefaultMaxRecipients = 100
)

func (s Server) defaults() Server {
	if s.MaxBytes <= 0 {
		s.MaxBytes = DefaultMaxBytes
	}
	if s.MaxRecipients <= 0 {
		s.MaxRecipients = DefaultMaxRecipients
	}
	if s.MaxConnections <= 0 {
		s.MaxConnections = 100
	}
	if s.MaxCommands <= 0 {
		s.MaxCommands = 1000
	}
	if s.Timeout <= 0 {
		s.Timeout = 5 * time.Minute
	}
	if s.DataTimeout <= 0 {
		s.DataTimeout = 10 * time.Minute
	}
	if s.ShutdownTimeout <= 0 {
		s.ShutdownTimeout = 30 * time.Second
	}
	if s.TLSConfig != nil {
		s.TLSConfig = s.TLSConfig.Clone()
		if s.TLSConfig.MinVersion < tls.VersionTLS12 {
			s.TLSConfig.MinVersion = tls.VersionTLS12
		}
	}
	return s
}

// ValidDomain reports whether name is a DNS host name in ASCII wire form
// without a trailing dot. Internationalized names must be supplied as A-labels.
func ValidDomain(name string) bool {
	if len(name) > 253 || name == "" {
		return false
	}
	for _, s := range strings.Split(name, ".") {
		if len(s) < 1 || len(s) > 63 || s[0] == '-' || s[len(s)-1] == '-' {
			return false
		}
		for _, c := range s {
			if c != '-' && !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
				return false
			}
		}
	}
	return true
}

// ValidAddress reports whether address is an ASCII dot-string mailbox with
// a DNS host name. It excludes quoted local parts and address literals.
func ValidAddress(address string) bool {
	local, domain, ok := strings.Cut(address, "@")
	if !ok || len(address) > 254 || len(local) == 0 || len(local) > 64 || local[0] == '.' || local[len(local)-1] == '.' || strings.Contains(local, "..") || !ValidDomain(domain) {
		return false
	}
	for _, c := range local {
		if c <= 32 || c >= 127 || strings.ContainsRune("()<>[]:;@\\,\"", c) {
			return false
		}
	}
	return true
}

var errLine = errors.New("smtp: invalid line ending or length")

// readLine keeps CRLF unambiguous. Never reinterpret a bare LF as a command
// boundary. The returned bytes belong to the reader until its next operation.
func readLine(b *bufio.Reader, limit int) ([]byte, error) {
	line, err := b.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return nil, errLine
	}
	if err != nil {
		return nil, err
	}
	if len(line) > limit || !bytes.HasSuffix(line, []byte("\r\n")) || bytes.IndexAny(line[:len(line)-2], "\x00\r") >= 0 {
		return nil, errLine
	}
	return line[:len(line)-2], nil
}

// Validate checks the size of each SMTP text line and requires a final CRLF.
func Validate(raw []byte) error {
	if len(raw) == 0 {
		return errLine
	}
	for len(raw) > 0 {
		i := bytes.IndexByte(raw, '\n')
		if i < 1 || i >= 1000 || raw[i-1] != '\r' || bytes.IndexAny(raw[:i-1], "\r\x00") >= 0 {
			return errLine
		}
		raw = raw[i+1:]
	}
	return nil
}
