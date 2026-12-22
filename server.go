package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

func (s Server) check() error {
	if !ValidDomain(s.Hostname) || (s.Submission || s.ImplicitTLS) && s.TLSConfig == nil ||
		s.Handler.Data == nil || s.Handler.Recipient == nil || s.Submission && s.Handler.Authenticate == nil {
		return errors.New("smtp: invalid server configuration")
	}
	return nil
}

// Serve closes the listener when ctx is canceled and allows active sessions
// to finish within ShutdownTimeout. The handler must honor its context.
func (s Server) Serve(ctx context.Context, ln net.Listener) error {
	s = s.defaults()
	if err := s.check(); err != nil {
		return err
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	sessions, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	var wg sync.WaitGroup
	slots := make(chan struct{}, s.MaxConnections)
	var failure error
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() == nil {
				failure = err
			}
			break
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() {
				defer func() { <-slots }()
				s.run(sessions, conn)
			})
		default:
			if !s.ImplicitTLS {
				_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
				_, _ = io.WriteString(conn, "421 4.3.2 Server busy\r\n")
			}
			_ = conn.Close()
		}
	}
	timer := time.AfterFunc(s.ShutdownTimeout, cancel)
	defer timer.Stop()
	wg.Wait()
	return failure
}

// ServeConn handles and closes a single connection. Cancellation is immediate.
func (s Server) ServeConn(ctx context.Context, conn net.Conn) error {
	s = s.defaults()
	if err := s.check(); err != nil {
		_ = conn.Close()
		return err
	}
	s.run(ctx, conn)
	return nil
}

type session struct {
	Server
	conn              net.Conn
	rd                *bufio.Reader
	env               Envelope
	extended, started bool
	failures          int
	command           string
	since             time.Time
}

func (s Server) run(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c := &session{Server: s, conn: conn, rd: bufio.NewReaderSize(conn, 16384), since: time.Now()}
	c.env.Remote = conn.RemoteAddr()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	if s.ImplicitTLS && !c.startTLS(ctx) {
		return
	}
	if h := s.Handler.Connect; h != nil {
		if err := h(ctx, c.env.Remote); err != nil {
			c.fail(err)
			return
		}
	}
	if !c.reply(220, s.Hostname+" ESMTP ready") {
		return
	}
	for i := 0; i < s.MaxCommands && c.failures < 10; i++ {
		if ctx.Err() != nil {
			return
		}
		_ = c.conn.SetDeadline(time.Now().Add(s.Timeout))
		c.command = "OTHER"
		line, err := readLine(c.rd, 12288)
		if err != nil {
			if errors.Is(err, errLine) {
				c.reply(500, "5.5.2 Invalid command line")
			}
			return
		}
		verb, args, _ := strings.Cut(string(line), " ")
		maxLine := 510
		if c.SMTPUTF8 && strings.EqualFold(verb, "MAIL") {
			maxLine += 10
		}
		if len(line) > maxLine && !strings.EqualFold(verb, "AUTH") || len(verb) > 16 || !ascii(verb) {
			c.reply(500, "5.5.2 Command too long")
			return
		}
		c.command = strings.ToUpper(verb)
		c.since = time.Now()
		request, done := context.WithTimeout(ctx, s.Timeout)
		keep := c.handle(request, ctx, strings.TrimSpace(args))
		done()
		if !keep {
			return
		}
	}
	c.command = "OTHER"
	c.reply(421, "4.7.0 Connection limit reached")
}

func (c *session) startTLS(ctx context.Context) bool {
	tlsConn := tls.Server(c.conn, c.TLSConfig)
	if tlsConn.HandshakeContext(ctx) != nil {
		return false
	}
	c.conn = tlsConn
	c.rd.Reset(tlsConn)
	c.env = Envelope{Remote: tlsConn.RemoteAddr(), TLS: true}
	c.extended, c.started = false, false
	return true
}
func (c *session) reply(code int, text string) bool {
	if code >= 400 {
		c.failures++
	}
	if c.Observe != nil {
		c.Observe(c.command, code, time.Since(c.since))
	}
	_, err := fmt.Fprintf(c.conn, "%d %s\r\n", code, text)
	return err == nil && code != 421
}

func (c *session) fail(err error) bool {
	var r *Reply
	if errors.As(err, &r) && r != nil && r.Code >= 400 && r.Code < 600 {
		msg := strings.TrimSpace(r.Status + " " + r.Text)
		if !strings.ContainsAny(msg, "\r\n\x00") && len(msg) <= 500 && ascii(msg) {
			return c.reply(r.Code, msg)
		}
	}
	return c.reply(451, "4.3.0 Temporary failure")
}

func (c *session) reset() {
	c.started = false
	c.env.From = ""
	c.env.SMTPUTF8 = false
	c.env.To = nil
}

func (c *session) handle(ctx, life context.Context, args string) bool {
	switch c.command {
	case "EHLO", "HELO":
		if !ValidDomain(args) && !(strings.HasPrefix(args, "[") && strings.HasSuffix(args, "]") && net.ParseIP(strings.TrimPrefix(args[1:len(args)-1], "IPv6:")) != nil) {
			return c.reply(501, "5.5.2 Invalid greeting")
		}
		c.reset()
		c.env.Hello = args
		c.extended = c.command == "EHLO"
		if !c.extended {
			return c.reply(250, c.Hostname)
		}
		caps := []string{c.Hostname, "SIZE " + strconv.FormatInt(c.MaxBytes, 10), "8BITMIME", "ENHANCEDSTATUSCODES"}
		if c.SMTPUTF8 {
			caps = append(caps, "SMTPUTF8")
		}
		if !c.env.TLS && c.TLSConfig != nil {
			caps = append(caps, "STARTTLS")
		}
		if c.env.TLS && c.Submission && c.env.Identity == "" {
			caps = append(caps, "AUTH PLAIN")
		}
		for _, cap := range caps {
			if _, err := fmt.Fprintf(c.conn, "250-%s\r\n", cap); err != nil {
				return false
			}
		}
		return c.reply(250, "HELP")
	case "STARTTLS":
		if args != "" || !c.extended || c.started || c.env.TLS || c.TLSConfig == nil {
			return c.reply(503, "5.5.1 STARTTLS unavailable")
		}
		if c.rd.Buffered() != 0 {
			c.reply(554, "5.5.1 Invalid TLS sequence")
			return false
		}
		return c.reply(220, "2.0.0 Ready to start TLS") && c.startTLS(ctx)
	case "AUTH":
		return c.auth(ctx, args)
	case "MAIL":
		if c.env.Hello == "" || c.started {
			return c.sequence()
		}
		if c.Submission && c.env.Identity == "" {
			return c.reply(530, "5.7.0 Authentication required")
		}
		from, params, ok := parsePath(args, "FROM:")
		if !ok || !ascii(params) || from != "" && !ValidUTF8Address(from) {
			return c.reply(501, "5.1.7 Invalid sender")
		}
		if params != "" && !c.extended {
			return c.sequence()
		}
		seen := map[string]bool{}
		for _, p := range strings.Fields(strings.ToUpper(params)) {
			key, value, _ := strings.Cut(p, "=")
			if seen[key] {
				return c.reply(501, "5.5.4 Repeated parameter")
			}
			seen[key] = true
			switch key {
			case "SMTPUTF8":
				if !c.SMTPUTF8 {
					return c.reply(555, "5.5.4 Unsupported parameter")
				}
				if p != "SMTPUTF8" {
					return c.reply(501, "5.5.4 SMTPUTF8 takes no value")
				}
			case "SIZE":
				size, err := strconv.ParseUint(value, 10, 63)
				if err != nil {
					return c.reply(501, "5.5.4 Invalid size")
				}
				if int64(size) > c.MaxBytes {
					return c.reply(552, "5.3.4 Message too large")
				}
			case "BODY":
				if value != "7BIT" && value != "8BITMIME" {
					return c.reply(501, "5.5.4 Unsupported body type")
				}
			default:
				return c.reply(555, "5.5.4 Unsupported parameter")
			}
		}
		if !ascii(from) && !seen["SMTPUTF8"] {
			return c.reply(550, "5.6.7 SMTPUTF8 required for sender")
		}
		if len(args) > 505 && !seen["SMTPUTF8"] {
			return c.reply(501, "5.5.2 MAIL line too long")
		}
		env := c.env
		env.SMTPUTF8 = seen["SMTPUTF8"]
		env.From = Mailbox(from)
		if c.Handler.Sender != nil {
			if err := c.Handler.Sender(ctx, env); err != nil {
				return c.fail(err)
			}
		}
		c.env = env
		c.started = true
		return c.reply(250, "2.1.0 Sender accepted")
	case "RCPT":
		if !c.started {
			return c.sequence()
		}
		to, params, ok := parsePath(args, "TO:")
		if !ok || !ValidUTF8Address(to) && (!ascii(to) || !strings.EqualFold(to, "postmaster")) {
			return c.reply(501, "5.1.3 Invalid recipient")
		}
		if params != "" {
			return c.reply(555, "5.5.4 Unsupported parameter")
		}
		if !ascii(to) && !c.env.SMTPUTF8 {
			return c.reply(553, "5.6.7 SMTPUTF8 required for recipient")
		}
		if !strings.EqualFold(to, "postmaster") {
			to = Mailbox(to)
		}
		if len(c.env.To) >= c.MaxRecipients {
			return c.reply(452, "4.5.3 Too many recipients")
		}
		env := c.env
		env.To = slices.Clone(env.To)
		if err := c.Handler.Recipient(ctx, env, to); err != nil {
			return c.fail(err)
		}
		if !slices.Contains(c.env.To, to) {
			c.env.To = append(c.env.To, to)
		}
		return c.reply(250, "2.1.5 Recipient accepted")
	case "DATA":
		if args != "" {
			return c.reply(501, "5.5.2 Unexpected parameter")
		}
		if len(c.env.To) == 0 {
			return c.sequence()
		}
		return c.data(life)
	case "RSET":
		c.reset()
		return c.reply(250, "2.0.0 Reset")
	case "VRFY":
		return c.reply(252, "2.5.2 Cannot verify user")
	case "NOOP":
		return c.reply(250, "2.0.0 OK")
	case "HELP":
		return c.reply(214, "EHLO HELO MAIL RCPT DATA RSET NOOP QUIT")
	case "QUIT":
		c.reply(221, "2.0.0 Bye")
		return false
	default:
		c.command = "OTHER"
		return c.reply(500, "5.5.2 Unknown command")
	}
}
func (c *session) sequence() bool { return c.reply(503, "5.5.1 Bad command sequence") }
func parsePath(args, prefix string) (string, string, bool) {
	if len(args) < len(prefix) || !strings.EqualFold(args[:len(prefix)], prefix) {
		return "", "", false
	}
	path, tail, ok := strings.Cut(strings.TrimLeft(args[len(prefix):], " "), ">")
	if !ok || !strings.HasPrefix(path, "<") || tail != "" && tail[0] != ' ' {
		return "", "", false
	}
	return path[1:], strings.TrimSpace(tail), true
}

func (c *session) auth(ctx context.Context, args string) bool {
	if !c.Submission || !c.extended || c.started || c.env.Identity != "" {
		return c.sequence()
	}
	if !c.env.TLS {
		return c.reply(538, "5.7.11 Encryption required")
	}
	fields := strings.Fields(args)
	if len(fields) < 1 || len(fields) > 2 || !strings.EqualFold(fields[0], "PLAIN") {
		return c.reply(504, "5.5.4 Unsupported mechanism")
	}
	var token string
	if len(fields) == 1 {
		if !c.reply(334, "") {
			return false
		}
		c.command = "OTHER"
		line, err := readLine(c.rd, 12288)
		if err != nil {
			return false
		}
		token = string(line)
		if token == "*" {
			return c.reply(501, "5.7.0 Authentication canceled")
		}
	} else {
		token = fields[1]
	}
	raw, err := base64.StdEncoding.DecodeString(token)
	parts := strings.Split(string(raw), "\x00")
	if err != nil || len(parts) != 3 || parts[1] == "" || parts[2] == "" || parts[0] != "" && parts[0] != parts[1] {
		return c.reply(501, "5.5.2 Invalid credentials format")
	}
	id, err := c.Handler.Authenticate(ctx, c.env.Remote, parts[1], parts[2])
	if err != nil {
		return c.fail(err)
	}
	if id == "" {
		return c.reply(535, "5.7.8 Authentication failed")
	}
	c.env.Identity = id
	return c.reply(235, "2.7.0 Authentication successful")
}
