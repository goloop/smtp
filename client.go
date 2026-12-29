package smtp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrTLSRequired means that a peer did not offer a required TLS upgrade.
var ErrTLSRequired = errors.New("smtp: TLS required")

// DANEServer authenticates a single SMTP destination using an already
// validated, usable DNSSEC TLSA policy. Never supply unvalidated records.
type DANEServer interface {
	ServerName() string
	Usable() bool
	VerifyConnection(tls.ConnectionState) error
}

// Client sends one message per connection. Supply a DialContext to restrict
// destinations. The default offers STARTTLS when available and verifies the
// peer certificate. A failed upgrade never falls back to cleartext.
type Client struct {
	Hostname                string
	TLSConfig               *tls.Config
	ImplicitTLS, RequireTLS bool
	Username, Password      string
	// RequireSMTPUTF8 also covers non-ASCII headers within a MIME tree.
	// Envelope and top-level header checks run automatically.
	RequireSMTPUTF8 bool
	// DANE selects authenticated STARTTLS for direct MX delivery. It
	// cannot be combined with password authentication or implicit TLS.
	DANE        DANEServer
	Timeout     time.Duration
	DialContext func(context.Context, string, string) (net.Conn, error)
	// BeforeCommit is called before sending the final DATA terminator.
	// A queue can record the start of the ambiguous interval here.
	BeforeCommit func(context.Context) error
	// Observe runs synchronously for each request awaiting a reply. It gets
	// a fixed stage name, reply code (zero without a full reply) and time.
	// No address, authentication data or reply text is passed.
	Observe func(stage string, code int, elapsed time.Duration)
}

// Result contains the last server reply, the stage, and transport details.
// Unknown indicates that a message may already have been accepted.
type Result struct {
	Stage        string
	Reply        Reply
	TLS, Unknown bool
	// SMTPUTF8 indicates usable SMTPUTF8 and 8BITMIME after any TLS upgrade.
	SMTPUTF8 bool
	// Remote is the connected peer, including on a failed upgrade.
	Remote net.Addr
	// TLSVersion is zero when the handshake did not complete.
	TLSVersion uint16
}

// Deliver sends raw to one recipient. An empty from requests a null return
// path. A nil error means the peer accepted DATA. A Reply error is an explicit
// refusal. Check Unknown before deciding whether to retry a transport error.
func (c Client) Deliver(ctx context.Context, address, from, to string, raw []byte) (Result, error) {
	return c.run(ctx, address, from, to, raw, false)
}

// Probe checks the greeting, TLS and any configured credentials. It sends
// NOOP and QUIT without starting a mail transaction.
func (c Client) Probe(ctx context.Context, address string) (Result, error) {
	return c.run(ctx, address, "", "", nil, true)
}

func (c Client) run(ctx context.Context, address, from, to string, raw []byte, probe bool) (Result, error) {
	res := Result{Stage: "connect"}
	senderBox, recipientBox := Mailbox(from), Mailbox(to)
	if !ValidDomain(c.Hostname) || !probe && recipientBox == "" || from != "" && senderBox == "" ||
		(c.Username == "") != (c.Password == "") || strings.ContainsAny(c.Username+c.Password, "\x00\r\n") {
		return res, errors.New("smtp: invalid envelope or client options")
	}
	if c.DANE != nil {
		if !c.DANE.Usable() || !ValidDomain(c.DANE.ServerName()) || c.ImplicitTLS || c.Username != "" ||
			c.TLSConfig != nil && (c.TLSConfig.InsecureSkipVerify || c.TLSConfig.VerifyConnection != nil || c.TLSConfig.VerifyPeerCertificate != nil) {
			return res, errors.New("smtp: invalid DANE policy or conflicting TLS options")
		}
		c.RequireTLS = true
	}
	from, to = senderBox, recipientBox
	needUTF8 := false
	if !probe {
		header, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
		if !utf8.Valid(header) {
			return res, ErrInvalidUTF8
		}
		needUTF8 = c.RequireSMTPUTF8 || RequiresSMTPUTF8(from, to, raw)
		if err := Validate(raw); err != nil {
			return res, err
		}
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return res, err
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	dial := c.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return res, err
	}
	defer conn.Close()
	res.Remote = conn.RemoteAddr()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return res, err
	}
	w := &wire{observe: c.Observe, conn: conn, rd: bufio.NewReaderSize(conn, 4096), res: &res}
	upgrade := func() error {
		res.Stage = "tls"
		cfg := &tls.Config{}
		if c.TLSConfig != nil {
			cfg = c.TLSConfig.Clone()
		}
		if cfg.ServerName == "" {
			cfg.ServerName = strings.TrimSuffix(host, ".")
		}
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		if cfg.InsecureSkipVerify && (c.RequireTLS || c.ImplicitTLS || c.Username != "") {
			return errors.New("smtp: authenticated TLS requires certificate verification")
		}
		if c.DANE != nil {
			// RFC 7672 requires authentication against the DNSSEC policy
			// in place of public PKIX. VerifyConnection runs before EHLO.
			cfg.ServerName = c.DANE.ServerName()
			cfg.ClientSessionCache = nil
			cfg.InsecureSkipVerify = true
			cfg.VerifyConnection = c.DANE.VerifyConnection
		}
		t := tls.Client(conn, cfg)
		if err := t.HandshakeContext(ctx); err != nil {
			return err
		}
		w.conn = t
		w.rd.Reset(t)
		res.TLS = true
		res.TLSVersion = t.ConnectionState().Version
		return nil
	}
	if c.ImplicitTLS {
		if err = upgrade(); err != nil {
			return res, err
		}
	}
	if err = w.request("banner", "", 220); err != nil {
		return res, err
	}
	ehlo := func() error { return w.request("ehlo", "EHLO "+c.Hostname, 250) }
	if err = ehlo(); err != nil {
		if (res.Reply.Code != 500 && res.Reply.Code != 502 && res.Reply.Code != 504) || c.RequireTLS || c.Username != "" {
			return res, err
		}
		if err = w.request("helo", "HELO "+c.Hostname, 250); err != nil {
			return res, err
		}
		w.caps = nil
	}
	if _, ok := w.caps["STARTTLS"]; ok && !res.TLS {
		if err = w.request("starttls", "STARTTLS", 220); err != nil {
			return res, err
		}
		if w.rd.Buffered() != 0 {
			return res, errors.New("smtp: data after STARTTLS reply")
		}
		if err = upgrade(); err != nil {
			return res, err
		}
		if err = ehlo(); err != nil {
			return res, err
		}
	}
	if !res.TLS && (c.RequireTLS || c.Username != "") {
		res.Stage = "tls"
		return res, ErrTLSRequired
	}
	_, utf8Offered := w.caps["SMTPUTF8"]
	_, eight := w.caps["8BITMIME"]
	res.SMTPUTF8 = utf8Offered && eight
	if needUTF8 && !res.SMTPUTF8 {
		res.Stage = "smtputf8"
		res.Reply = Reply{}
		return res, ErrSMTPUTF8Required
	}
	needEight := !probe && (needUTF8 || eightBit(raw))
	if needEight && !eight {
		res.Stage = "8bitmime"
		res.Reply = Reply{}
		return res, Err8BitMIMERequired
	}
	if c.Username != "" {
		if !strings.Contains(" "+strings.ToUpper(w.caps["AUTH"])+" ", " PLAIN ") {
			return res, errors.New("smtp: AUTH PLAIN unavailable")
		}
		token := base64.StdEncoding.EncodeToString([]byte("\x00" + c.Username + "\x00" + c.Password))
		if err = w.request("auth", "AUTH PLAIN "+token, 235); err != nil {
			return res, err
		}
	}
	if probe {
		if err = w.request("noop", "NOOP", 250); err != nil {
			return res, err
		}
		_ = w.conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(w.conn, "QUIT\r\n")
		return res, nil
	}
	sender := "MAIL FROM:<" + from + ">"
	if _, ok := w.caps["SIZE"]; ok {
		sender += fmt.Sprintf(" SIZE=%d", len(raw))
	}
	if needUTF8 {
		sender += " SMTPUTF8"
	}
	if needEight {
		sender += " BODY=8BITMIME"
	}
	if err = w.request("mail", sender, 250); err != nil {
		return res, err
	}
	recipient := "RCPT TO:<" + to + ">"
	if _, ok := w.caps["DSN"]; ok && from == "" {
		recipient += " NOTIFY=NEVER"
	}
	if err = w.request("rcpt", recipient, 250, 251, 252); err != nil {
		return res, err
	}
	if err = w.request("data", "DATA", 354); err != nil {
		return res, err
	}
	bw := bufio.NewWriterSize(w.conn, 32<<10)
	for line := range bytes.Lines(raw) {
		if line[0] == '.' {
			if err = bw.WriteByte('.'); err != nil {
				return res, w.refused(err)
			}
		}
		if _, err = bw.Write(line); err != nil {
			return res, w.refused(err)
		}
	}
	if err = bw.Flush(); err != nil {
		return res, w.refused(err)
	}
	if c.BeforeCommit != nil {
		if err = c.BeforeCommit(ctx); err != nil {
			return res, err
		}
	}
	err = w.request("commit", ".", 250)
	if err != nil {
		res.Unknown = res.Reply.Code < 400 || res.Reply.Code >= 600
		return res, err
	}
	// QUIT is courtesy. Never downgrade a positive final reply to a retry.
	_ = w.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = io.WriteString(w.conn, "QUIT\r\n")
	return res, nil
}

type wire struct {
	observe func(string, int, time.Duration)
	conn    net.Conn
	rd      *bufio.Reader
	res     *Result
	caps    map[string]string
}

func (w *wire) request(stage, command string, want ...int) error {
	w.res.Stage = stage
	w.res.Reply = Reply{}
	if w.observe != nil {
		start := time.Now()
		defer func() { w.observe(stage, w.res.Reply.Code, time.Since(start)) }()
	}
	if command != "" {
		if _, err := io.WriteString(w.conn, command+"\r\n"); err != nil {
			return err
		}
	}
	return w.read(stage, want)
}

// refused runs after a failed write of the message body. A peer that
// refuses a message early, for example for its size, replies and closes
// while the client is still sending. The reply, when it can still be read,
// is a better answer than the write error.
func (w *wire) refused(cause error) error {
	last := w.res.Reply
	_ = w.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var reply *Reply
	if err := w.read("data", nil); errors.As(err, &reply) {
		return err
	}
	w.res.Reply = last
	return cause
}

func (w *wire) read(stage string, want []int) error {
	if stage == "ehlo" {
		w.caps = map[string]string{}
	}
	bad := errors.New("smtp: malformed reply")
	var code int
	for i := 0; i < 100; i++ {
		b, err := readLine(w.rd, 2048)
		if err != nil {
			return err
		}
		if len(b) < 3 || len(b) > 3 && b[3] != ' ' && b[3] != '-' {
			return bad
		}
		n, err := strconv.Atoi(string(b[:3]))
		if err != nil || n < 200 || n >= 600 || i > 0 && n != code {
			return bad
		}
		code = n
		text := strings.TrimSpace(string(b[min(len(b), 4):]))
		if stage == "ehlo" && i > 0 {
			name, value, _ := strings.Cut(text, " ")
			w.caps[strings.ToUpper(name)] = value
		}
		if len(b) > 3 && b[3] == '-' {
			continue
		}
		status, rest, _ := strings.Cut(text, " ")
		if len(status) >= 5 && status[1] == '.' && strings.Count(status, ".") == 2 && status[0] == b[0] {
			w.res.Reply.Status = status
			text = rest
		}
		w.res.Reply.Code = code
		w.res.Reply.Text = text
		for _, ok := range want {
			if code == ok {
				return nil
			}
		}
		if code >= 400 {
			return &w.res.Reply
		}
		return bad
	}
	return bad
}

// eightBit reports whether raw has an octet outside ASCII.
func eightBit(raw []byte) bool {
	for len(raw) >= 8 {
		if binary.LittleEndian.Uint64(raw)&0x8080808080808080 != 0 {
			return true
		}
		raw = raw[8:]
	}
	for _, b := range raw {
		if b >= utf8.RuneSelf {
			return true
		}
	}
	return false
}
