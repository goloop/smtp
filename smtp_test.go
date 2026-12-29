package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	std "net/smtp"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const raw = "From: x@example.org\r\nTo: a@example.com\r\n\r\n..one\r\n.\r\nlast\r\n"

func start(t *testing.T, s Server) string {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	s.ShutdownTimeout = 200 * time.Millisecond
	go func() { done <- s.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return ln.Addr().String()
}
func capture(t *testing.T, out chan Envelope) Server {
	return Server{Hostname: "mx.example.com", TempDir: t.TempDir(), Timeout: 3 * time.Second, Handler: Handler{
		Recipient: func(_ context.Context, _ Envelope, to string) error {
			if to != "a@example.com" {
				return Reject(550, "5.1.1", "Unknown mailbox")
			}
			return nil
		},
		Data: func(_ context.Context, env Envelope, r io.Reader) error {
			data, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			if string(data) != raw {
				t.Errorf("wrong data: %q", data)
			}
			out <- env
			return nil
		},
	}}
}

func TestTransfer(t *testing.T) {
	out := make(chan Envelope, 2)
	addr := start(t, capture(t, out))
	c, err := std.Dial(addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err = c.Mail(""); err != nil {
		t.Fatal(err)
	}
	if err = c.Rcpt("nobody@example.org"); err == nil {
		t.Fatal("allowed relay")
	}
	if err = c.Rcpt("a@example.com"); err != nil {
		t.Fatal(err)
	}
	w, err := c.Data()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(w, raw); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	env := <-out
	if env.From != "" || len(env.To) != 1 || env.To[0] != "a@example.com" || env.TLS {
		t.Fatal(env)
	}
	res, err := (Client{Hostname: "mx.example.org"}).Deliver(t.Context(), addr, "x@example.org", "other@example.org", []byte(raw))
	var denial *Reply
	if !errors.As(err, &denial) || denial.Code != 550 || res.Reply.Status != "5.1.1" || res.Stage != "rcpt" || res.Unknown {
		t.Fatal(res, err)
	}
}
func TestMissingUpgrade(t *testing.T) {
	addr := start(t, capture(t, make(chan Envelope, 1)))
	c := Client{Hostname: "client.example.org", RequireTLS: true}
	result, err := c.Probe(t.Context(), addr)
	if !errors.Is(err, ErrTLSRequired) || result.Remote == nil || result.Remote.String() != addr || result.Stage != "tls" || result.TLS || result.TLSVersion != 0 {
		t.Fatal(result, err)
	}
}
func TestSubmission(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	for _, implicit := range []bool{true, false} {
		t.Run(fmt.Sprint(implicit), func(t *testing.T) {
			out := make(chan Envelope, 1)
			s := capture(t, out)
			s.TLSConfig = &tls.Config{Certificates: srv.TLS.Certificates}
			s.Submission = true
			s.ImplicitTLS = implicit
			s.Handler.Authenticate = func(ctx context.Context, peer net.Addr, user, pass string) (string, error) {
				if user == "a" && pass == "ok" {
					return "account", nil
				}
				return "", nil
			}
			addr := start(t, s)
			client := Client{Hostname: "work.example.org", TLSConfig: &tls.Config{RootCAs: pool}, ImplicitTLS: implicit, Username: "a", Password: "wrong"}
			res, e := client.Deliver(t.Context(), addr, "x@example.org", "a@example.com", []byte(raw))
			if e == nil || res.Reply.Code != 535 {
				t.Fatal(res, e)
			}
			if _, err := client.Probe(t.Context(), addr); err == nil {
				t.Fatal("probe authenticated with invalid password")
			}
			client.Password = "ok"
			if probe, err := client.Probe(t.Context(), addr); err != nil || !probe.TLS || probe.Stage != "noop" || len(out) != 0 {
				t.Fatal(probe, err)
			}
			res, e = client.Deliver(t.Context(), addr, "x@example.org", "a@example.com", []byte(raw))
			if e != nil || res.Stage != "commit" || !res.TLS || res.Unknown || res.Remote == nil || res.Remote.String() != addr || res.TLSVersion < tls.VersionTLS12 {
				t.Fatal(res, e)
			}
			if env := <-out; env.Identity != "account" || !env.TLS || env.Hello != client.Hostname {
				t.Fatal(env)
			}
		})
	}
}
func dialog(t *testing.T, addr string, steps ...any) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rd := textproto.NewReader(bufio.NewReader(conn))
	for _, step := range steps {
		switch arg := step.(type) {
		case string:
			if _, err = io.WriteString(conn, arg+"\r\n"); err != nil {
				t.Fatal(err)
			}
		case int:
			if _, _, err = rd.ReadResponse(arg); err != nil {
				t.Fatal(err)
			}
		}
	}
}
func TestStateAndLimits(t *testing.T) {
	out := make(chan Envelope, 3)
	s := capture(t, out)
	s.MaxBytes = 12
	s.MaxRecipients = 1
	addr := start(t, s)
	dialog(t, addr, 220, "MAIL FROM:<>", 503, "EHLO host", 250, "AUTH PLAIN", 503, "DATA", 503, "MAIL FROM:<> SIZE=200", 552, "MAIL FROM:<>", 250, "RCPT TO:<a@example.com>", 250, "RCPT TO:<b@example.org>", 452, "RSET", 250, "DATA", 503, "QUIT", 221)
	for _, body := range []string{"part\n.", "part\rx", "12345678901", "partial"} {
		steps := []any{220, "HELO host", 250, "MAIL FROM:<>", 250, "RCPT TO:<a@example.com>", 250, "DATA", 354, body}
		if len(body) == 11 {
			steps = append(steps, 552)
		} else if body != "partial" {
			steps = append(steps, 554)
		}
		dialog(t, addr, steps...)
	}
	if len(out) != 0 {
		t.Fatal("handler ran for incomplete input")
	}
}
func TestCommitResponse(t *testing.T) {
	for _, code := range []int{0, 451, 550, 250} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			left, right := net.Pipe()
			defer left.Close()
			client := Client{Hostname: "sender.test", Timeout: time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) { return left, nil }}
			go func() {
				defer right.Close()
				reader := bufio.NewReader(right)
				for _, line := range []string{"220 ready", "250 peer", "250 ok", "250 ok", "354 go"} {
					fmt.Fprint(right, line+"\r\n")
					_, _ = reader.ReadString('\n')
				}
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					if line == ".\r\n" {
						break
					}
				}
				if code > 0 {
					fmt.Fprintf(right, "%d done\r\n", code)
				}
			}()
			res, e := client.Deliver(t.Context(), "mx.example.com:25", "", "a@example.com", []byte(raw))
			if res.Stage != "commit" || res.Unknown != (code == 0) || (e == nil) != (code == 250) {
				t.Fatal(res, e)
			}
		})
	}
}
func TestNoAuthWithoutTLS(t *testing.T) {
	s := capture(t, make(chan Envelope, 1))
	s.Submission = true
	s.TLSConfig = &tls.Config{}
	s.Handler.Authenticate = func(context.Context, net.Addr, string, string) (string, error) {
		t.Error("plaintext auth")
		return "", nil
	}
	dialog(t, start(t, s), 220, "EHLO client.example.com", 250, "AUTH PLAIN", 538, "MAIL FROM:<>", 530, "QUIT", 221)
}
func FuzzAddress(f *testing.F) {
	for _, s := range []string{"a+tag@xn--bcher-kva.test", "..@test", "one@a\r\n", "a@d", "a..x@d"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if ValidAddress(s) {
			if strings.Count(s, "@") != 1 || strings.ContainsAny(s, "\x00\r\n <>") {
				t.Fatal("invalid address")
			}
			v, p, ok := parsePath("FROM:<"+s+">", "FROM:")
			if !ok || p != "" || v != s {
				t.Fatal("not round trippable")
			}
		}
	})
}

type testDANE struct {
	usable bool
	name   string
	verify func(tls.ConnectionState) error
}

func (p testDANE) Usable() bool                                 { return p.usable }
func (p testDANE) ServerName() string                           { return p.name }
func (p testDANE) VerifyConnection(s tls.ConnectionState) error { return p.verify(s) }

func TestDANE(t *testing.T) {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	out := make(chan Envelope, 2)
	server := capture(t, out)
	plain := start(t, server)
	server.TLSConfig = &tls.Config{Certificates: srv.TLS.Certificates}
	addr := start(t, server)
	calls := 0
	policy := testDANE{true, "mx.example.org", func(s tls.ConnectionState) error {
		calls++
		if s.ServerName != "mx.example.org" || len(s.PeerCertificates) == 0 || !srv.Certificate().Equal(s.PeerCertificates[0]) {
			t.Fatal("incorrect peer or SNI")
		}
		return nil
	}}
	original := &tls.Config{ServerName: "before.example"}
	c := Client{Hostname: "client.example.org", DANE: policy, TLSConfig: original}
	if _, e := c.Probe(t.Context(), plain); !errors.Is(e, ErrTLSRequired) {
		t.Fatal(e)
	}
	if r, e := c.Deliver(t.Context(), addr, "", "a@example.com", []byte(raw)); e != nil || !r.TLS || calls != 1 || len(out) != 1 {
		t.Fatal(r, e, calls, len(out))
	}
	if original.InsecureSkipVerify || original.VerifyConnection != nil || original.ServerName != "before.example" {
		t.Fatal("mutated TLS settings")
	}
	refused := errors.New("unrecognized peer")
	policy.verify = func(tls.ConnectionState) error { return refused }
	c.DANE = policy
	if r, e := c.Deliver(t.Context(), addr, "", "a@example.com", []byte(raw)); !errors.Is(e, refused) || r.Stage != "tls" || r.Unknown || len(out) != 1 {
		t.Fatal(r, e)
	}
	for _, bad := range []Client{
		{DANE: policy, Username: "a", Password: "secret"},
		{DANE: policy, ImplicitTLS: true},
		{DANE: testDANE{name: "mx.example.org"}},
		{DANE: testDANE{usable: true, name: ""}},
		{DANE: policy, TLSConfig: &tls.Config{InsecureSkipVerify: true}},
		{DANE: policy, TLSConfig: &tls.Config{VerifyConnection: policy.verify}},
	} {
		bad.Hostname = c.Hostname
		bad.DialContext = func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dialed on conflicting policy")
			return nil, nil
		}
		if _, e := bad.Probe(t.Context(), addr); e == nil {
			t.Fatal(bad)
		}
	}
}

func TestNullSenderDSN(t *testing.T) {
	for _, tc := range []struct{ from, cap, suffix string }{
		{"", "250-peer\r\n250 DSN", " NOTIFY=NEVER"},
		{"", "250 peer", ""},
		{"x@example.com", "250-peer\r\n250 DSN", ""},
	} {
		left, right := net.Pipe()
		c := Client{Hostname: "sender.test", Timeout: time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) { return left, nil }}
		seen := make(chan string, 1)
		go func() {
			defer right.Close()
			rd := bufio.NewReader(right)
			for _, line := range []string{"220 ready", tc.cap, "250 ok"} {
				fmt.Fprint(right, line+"\r\n")
				got, _ := rd.ReadString('\n')
				if line == "250 ok" {
					seen <- got
				}
			}
			fmt.Fprint(right, "550 no\r\n")
		}()
		result, err := c.Deliver(t.Context(), "mx.example.com:25", tc.from, "a@example.org", []byte(raw))
		if err == nil || result.Stage != "rcpt" {
			t.Fatal(result, err)
		}
		if got := <-seen; got != "RCPT TO:<a@example.org>"+tc.suffix+"\r\n" {
			t.Fatal(got)
		}
	}
}

func TestEightBitTransportRequired(t *testing.T) {
	for _, offer := range []string{"250 peer", "250-peer\r\n250 SMTPUTF8"} {
		left, right := net.Pipe()
		c := Client{Hostname: "sender.test", Timeout: time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) { return left, nil }}
		command := make(chan string, 1)
		go func() {
			defer right.Close()
			rd := bufio.NewReader(right)
			fmt.Fprint(right, "220 peer\r\n")
			_, _ = rd.ReadString('\n')
			fmt.Fprint(right, offer+"\r\n")
			got, _ := rd.ReadString('\n')
			command <- got
		}()
		wire := []byte("Subject: News\r\nContent-Transfer-Encoding: 8bit\r\n\r\nВітаю\r\n")
		res, err := c.Deliver(t.Context(), "peer.test:25", "from@sender.test", "to@peer.test", wire)
		if !errors.Is(err, Err8BitMIMERequired) || res.Stage != "8bitmime" || res.Unknown || res.Reply.Code != 0 || <-command != "" {
			t.Fatal(res, err)
		}
	}
}

func TestReplyObservers(t *testing.T) {
	server := capture(t, make(chan Envelope, 1))
	events := make(chan string, 24)
	server.Observe = func(command string, code int, d time.Duration) {
		if d < 0 {
			t.Error("negative duration")
		}
		events <- fmt.Sprint(command, "/", code)
	}
	addr := start(t, server)
	var seen []string
	client := Client{Hostname: "sender.example.org", Observe: func(stage string, code int, d time.Duration) {
		if d < 0 {
			t.Error("negative duration")
		}
		seen = append(seen, fmt.Sprint(stage, "/", code))
	}}
	if _, err := client.Deliver(t.Context(), addr, "x@example.org", "a@example.com", []byte(raw)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, " ") != "banner/220 ehlo/250 mail/250 rcpt/250 data/354 commit/250" {
		t.Fatal(seen)
	}
	for _, want := range []string{"/220", "EHLO/250", "MAIL/250", "RCPT/250", "DATA/354", "DATA/250", "QUIT/221"} {
		select {
		case got := <-events:
			if got != want {
				t.Fatal(got, want)
			}
		case <-time.After(time.Second):
			t.Fatal("did not observe", want)
		}
	}
	seen = nil
	if _, err := client.Deliver(t.Context(), addr, "x@example.org", "blocked@example.com", []byte(raw)); err == nil {
		t.Fatal("unexpected delivery")
	}
	if strings.Join(seen, " ") != "banner/220 ehlo/250 mail/250 rcpt/550" {
		t.Fatal(seen)
	}
	wire := &wire{rd: bufio.NewReader(strings.NewReader("response with a private value\r\n")), res: &Result{}, observe: client.Observe}
	if err := wire.request("banner", "", 220); err == nil || seen[len(seen)-1] != "banner/0" {
		t.Fatal(err, seen)
	}
}

type busy struct{}

func (busy) Error() string   { return "too many open files" }
func (busy) Temporary() bool { return true }
func (busy) Timeout() bool   { return false }

type flaky struct {
	net.Listener
	failures atomic.Int32
}

func (f *flaky) Accept() (net.Conn, error) {
	if f.failures.Add(-1) >= 0 {
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: busy{}}
	}
	return f.Listener.Accept()
}

func TestTemporaryAcceptError(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := &flaky{Listener: base}
	ln.failures.Store(3)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- capture(t, make(chan Envelope, 1)).Serve(ctx, ln) }()
	dialog(t, base.Addr().String(), 220, "QUIT", 221)
	cancel()
	if err = <-done; err != nil || ln.failures.Load() >= 0 {
		t.Fatal(err, ln.failures.Load())
	}
}

func TestShutdownEndsIdleSessions(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := capture(t, make(chan Envelope, 1))
	s.ShutdownTimeout = time.Minute
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	conn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	rd := textproto.NewReader(bufio.NewReader(conn))
	if _, _, err = rd.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "EHLO client.example.org\r\n")
	if _, _, err = rd.ReadResponse(250); err != nil {
		t.Fatal(err)
	}
	cancel()
	if _, _, err = rd.ReadResponse(421); err != nil {
		t.Fatal("idle session was not told about the shutdown:", err)
	}
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("idle session delayed the shutdown")
	}
}

func TestPipelining(t *testing.T) {
	out := make(chan Envelope, 1)
	addr := start(t, capture(t, out))
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rd := textproto.NewReader(bufio.NewReader(conn))
	if _, _, err = rd.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "EHLO client.example.org\r\n")
	_, offer, err := rd.ReadResponse(250)
	if err != nil || !strings.Contains(offer, "\nPIPELINING\n") || !strings.HasSuffix(offer, "\nHELP") {
		t.Fatalf("%q %v", offer, err)
	}
	fmt.Fprint(conn, "MAIL FROM:<x@example.org>\r\nRCPT TO:<nobody@example.org>\r\nRCPT TO:<a@example.com>\r\nDATA\r\n")
	for _, code := range []int{250, 550, 250, 354} {
		if _, _, err = rd.ReadResponse(code); err != nil {
			t.Fatal(code, err)
		}
	}
	fmt.Fprint(conn, strings.ReplaceAll(raw, "\r\n.", "\r\n..")+".\r\nQUIT\r\n")
	for _, code := range []int{250, 221} {
		if _, _, err = rd.ReadResponse(code); err != nil {
			t.Fatal(code, err)
		}
	}
	if env := <-out; env.From != "x@example.org" || len(env.To) != 1 {
		t.Fatal(env)
	}
}

func TestMailParameters(t *testing.T) {
	out := make(chan Envelope, 1)
	addr := start(t, capture(t, out))
	dialog(t, addr, 220, "EHLO client.example.org", 250,
		"MAIL FROM:<x@example.org> AUTH=<>", 555,
		"MAIL FROM:<@relay.example.net,@hub.example.net:x@example.org>", 250,
		"RCPT TO:<@mx.example.com:a@example.com>", 250,
		"DATA", 354, strings.ReplaceAll(raw, "\r\n.", "\r\n..")+".", 250, "QUIT", 221)
	if env := <-out; env.From != "x@example.org" || len(env.To) != 1 || env.To[0] != "a@example.com" {
		t.Fatal(env)
	}

	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	s := capture(t, out)
	s.TLSConfig = &tls.Config{Certificates: srv.TLS.Certificates}
	s.Submission, s.ImplicitTLS = true, true
	s.Handler.Authenticate = func(context.Context, net.Addr, string, string) (string, error) { return "account", nil }
	conn, err := tls.Dial("tcp", start(t, s), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	rd := textproto.NewReader(bufio.NewReader(conn))
	for _, step := range []struct {
		send string
		code int
	}{
		{"", 220}, {"EHLO client.example.org", 250}, {"AUTH PLAIN AGEAb2s=", 235},
		{"MAIL FROM:<x@example.org> AUTH=", 501},
		{"MAIL FROM:<x@example.org> AUTH=<> AUTH=<>", 501},
		{"MAIL FROM:<x@example.org> AUTH=u+GG@example.org", 501},
		{"MAIL FROM:<x@example.org> AUTH=u=v@example.org", 501},
		{"MAIL FROM:<x@example.org> AUTH=u@@example.org", 501},
		{"MAIL FROM:<x@example.org> AUTH=a..b@example.org", 501},
		{"MAIL FROM:<x@example.org> AUTH=u@example..org", 501},
		{"MAIL FROM:<x@example.org> AUTH=<>", 250}, {"RSET", 250},
		{"MAIL FROM:<x@example.org> AUTH=+3C+3E", 250}, {"RSET", 250},
		{"MAIL FROM:<x@example.org> AUTH=+22a+20b+22@example.org", 250}, {"RSET", 250},
		{"MAIL FROM:<x@example.org> AUTH=+22a@b+22@[IPv6:::1]", 250}, {"RSET", 250},
		{"MAIL FROM:<x@example.org> auth=User+2Bx+40Example.org body=8bitmime", 250}, {"RSET", 250},
		{"MAIL FROM:<x@example.org> AUTH=u+3dv@example.org", 250}, {"RSET", 250},
		{"MAIL FROM:<x@example.org> SIZE=10 AUTH=" + strings.Repeat("x", 480) + "+40example.org", 250},
		{"QUIT", 221},
	} {
		if step.send != "" {
			fmt.Fprint(conn, step.send+"\r\n")
		}
		if _, _, err = rd.ReadResponse(step.code); err != nil {
			t.Fatal(step.send[:min(len(step.send), 40)], err)
		}
	}
}

// A refusal in the middle of DATA must reach a peer that is still sending.
func TestRefusalReachesSender(t *testing.T) {
	s := capture(t, make(chan Envelope, 1))
	s.MaxBytes = 1000
	addr := start(t, s)
	for _, tc := range []struct {
		body string
		want int
	}{
		{strings.Repeat(strings.Repeat("x", 76)+"\r\n", 8000), 552},
		{"bare\nline\r\n" + strings.Repeat("y\r\n", 100000), 554},
	} {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		// Keep the sender writing while the server sends the refusal.
		t.Cleanup(func() { conn.Close() })
		if err := conn.(*net.TCPConn).SetWriteBuffer(8192); err != nil {
			t.Fatal(err)
		}
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		rd := textproto.NewReader(bufio.NewReader(conn))
		for _, step := range []string{"", "HELO client.example.org", "MAIL FROM:<>", "RCPT TO:<a@example.com>", "DATA"} {
			if step != "" {
				fmt.Fprint(conn, step+"\r\n")
			}
			if _, _, err = rd.ReadResponse(0); err != nil {
				t.Fatal(step, err)
			}
		}
		// The write may fail as the server closes its end. The reply
		// must still be readable, just as in wire.refused.
		_, writeErr := io.WriteString(conn, tc.body+".\r\n")
		if _, _, err = rd.ReadResponse(tc.want); err != nil {
			t.Fatalf("want %d, read: %v, write: %v", tc.want, err, writeErr)
		}
		if _, err = rd.ReadLine(); !errors.Is(err, io.EOF) {
			t.Fatal("session continued after an invalid stream:", err)
		}
	}
}

type brokenPipe struct {
	net.Conn
	broken atomic.Bool
}

func (b *brokenPipe) Write(p []byte) (int, error) {
	if b.broken.Load() {
		return 0, io.ErrClosedPipe
	}
	if string(p) == "DATA\r\n" {
		defer b.broken.Store(true)
	}
	return b.Conn.Write(p)
}

func TestEarlyRefusal(t *testing.T) {
	for _, final := range []string{"552 5.3.4 Message too large", ""} {
		left, right := net.Pipe()
		client := Client{Hostname: "sender.test", Timeout: 5 * time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) {
			return &brokenPipe{Conn: left}, nil
		}}
		go func() {
			defer right.Close()
			reader := bufio.NewReader(right)
			for _, line := range []string{"220 ready", "250 peer", "250 ok", "250 ok"} {
				fmt.Fprint(right, line+"\r\n")
				_, _ = reader.ReadString('\n')
			}
			fmt.Fprint(right, "354 go\r\n")
			if final != "" {
				fmt.Fprint(right, final+"\r\n")
			}
		}()
		res, err := client.Deliver(t.Context(), "mx.example.com:25", "", "a@example.com", []byte(raw))
		var denial *Reply
		if final != "" && (!errors.As(err, &denial) || denial.Code != 552 || res.Reply.Status != "5.3.4" || res.Unknown) {
			t.Fatal(res, err)
		}
		if final == "" && (!errors.Is(err, io.ErrClosedPipe) || res.Reply.Code != 354 || res.Unknown) {
			t.Fatal(res, err)
		}
		_ = left.Close()
	}
}

func TestAuthParameterSyntax(t *testing.T) {
	for value, want := range map[string]bool{
		"<>": true, "u@example.org": true, "User+2Bx+40Example.org": true, "u+3dv@example.org": true,
		"+3C+3E": true, "+3C>": true, "<+3e": true, "a.b@example.org": true,
		"+22a+20b+22@example.org": true, "+22a@b+22@example.org": true,
		"+22a+5C+22b+22@example.org": true, "+22+22@example.org": true,
		"u@[192.0.2.1]": true, "u@[IPv6:2001:db8::1]": true, "u@[ipv6:::1]": true,
		"u@[001.0.0.1]": true, "u@[IPv6:::ffff:192.0.2.1]": true,
		"u@[1.2.3]": false, "u@[1.2.3.0001]": false, "u@[1.2.a.4]": false,
		"u+2Btag@example.org": true, "u+C3+A9@example.org": true,
		"u@@example.org": false, "a..b@example.org": false, "u@example..org": false,
		".a@example.org": false, "a.@example.org": false, "a:b@example.org": false,
		"+22a+22b@example.org": false, "+22a@example.org": false, "+22a+5C+22@example.org": false,
		"u@-example.org": false, "u@[999.0.0.1]": false, "u@[::1]": false,
		"u@[IPv6:bad]": false, "u@[IPv6:127.0.0.1]": false, "u@[IPv6:fe80::1%eth0]": false,
		"u@[bad]": false, "u@[IPv6:::1": false, "u+FF@example.org": false,
		"+22a+0Db+22@example.org": false, "+22a+09b+22@example.org": false,
		"": false, "u+GG@example.org": false, "u=v@example.org": false, "user@example.org+4": false,
		"user+": false, "user+20name@example.org": false, "example.org": false, "@example.org": false,
		"user@": false, "u\x7f@example.org": false, "u+00@example.org": false, "u\u00e9@example.org": false,
	} {
		if got := validAuthParam(value); got != want {
			t.Errorf("%q: %v, want %v", value, got, want)
		}
	}
}
