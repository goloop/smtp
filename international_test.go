package smtp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

const ukrainian = "xn--80aikifvh.xn--j1amh"

func TestMailbox(t *testing.T) {
	for input, want := range map[string]string{
		"Case+tag@EXAMPLE.TEST":  "Case+tag@example.test",
		"киі\u0308в@приклад.укр": "киі\u0308в@" + ukrainian,
		"a@bücher.example":       "a@xn--bcher-kva.example",
		"A@міс то.test":          "", "ім\u200dя@example.test": "", "ім\u202eя@x.test": "",
		"тест\u00a0@x.test": "", "user@exa\u200bmple.test": "", "tést..@x.test": "",
		strings.Repeat("ї", 33) + "@org.test": "", "u\xf1@x.test": "", "name@\xd0.test": "",
		"two@names@host": "", "a@ｅxample.org": "", "a@xn--.test": "", "<me>@mail.test": "", "a@a.test\nMAIL": "",
	} {
		if got := Mailbox(input); got != want || ValidUTF8Address(input) != (want != "") {
			t.Errorf("%q -> %q, want %q", input, got, want)
		}
	}
	if ValidAddress("користувач@приклад.укр") || !ValidAddress("user@"+ukrainian) {
		t.Fatal("ASCII profile changed")
	}
}

func international(t *testing.T, out chan Envelope) Server {
	t.Helper()
	s := capture(t, out)
	s.SMTPUTF8 = true
	s.Handler.Recipient = func(context.Context, Envelope, string) error { return nil }
	s.Handler.Data = func(_ context.Context, env Envelope, r io.Reader) error { out <- env; return nil }
	return s
}

func TestInternationalReset(t *testing.T) {
	out := make(chan Envelope, 5)
	addr := start(t, international(t, out))
	dialog(t, addr, 220, "EHLO host", 250, "MAIL FROM:<привіт@приклад.укр>", 550,
		"MAIL FROM:<> SMTPUTF8=1", 501, "MAIL FROM:<> SMTPUTF8=", 501, "MAIL FROM:<> SMTPUTF8 SMTPUTF8", 501,
		"MAIL FROM:<> SMTPUTF8", 250, "RSET", 250, "MAIL FROM:<>", 250, "RCPT TO:<тест@host.test>", 553,
		"RCPT TO:<a@host.test>", 250, "DATA", 354, "Subject: Вітаю\r\n\r\nHello\r\n.", 554,
		"MAIL FROM:<тест@приклад.укр> smtputf8 BODY=8BITMIME", 250, "RCPT TO:<Ім'я@приклад.укр>", 250, "DATA", 354,
		"Subject: Вітаю\r\n\r\nТекст\r\n.", 250, "MAIL FROM:<>", 250, "RCPT TO:<a@host.test>", 250, "DATA", 354,
		"Subject: plain\r\n\r\nТекст\r\n.", 250, "QUIT", 221)
	if len(out) != 2 {
		t.Fatalf("accepted %d messages", len(out))
	}
	if v := <-out; !v.SMTPUTF8 || v.From != "тест@"+ukrainian || v.To[0] != "Ім'я@"+ukrainian {
		t.Fatal(v)
	}
	if v := <-out; v.SMTPUTF8 || v.From != "" {
		t.Fatal(v)
	}
	dialog(t, addr, 220, "EHLO host", 250, "MAIL FROM:<> SMTPUTF8", 250, "RCPT TO:<a@host.test>", 250,
		"DATA", 354, "Subject: \xff\r\n\r\ntext\r\n.", 554, "QUIT", 221)
	s := international(t, out)
	s.SMTPUTF8 = false
	dialog(t, start(t, s), 220, "EHLO host", 250, "MAIL FROM:<> SMTPUTF8", 555, "QUIT", 221)
	if len(out) != 0 {
		t.Fatal("accepted invalid message")
	}
}

func TestInternationalClient(t *testing.T) {
	out := make(chan Envelope, 10)
	s := international(t, out)
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	s.TLSConfig = cert.TLS
	pool := x509.NewCertPool()
	pool.AddCert(cert.Certificate())
	addr := start(t, s)
	c := Client{Hostname: "sender.test", RequireTLS: true, TLSConfig: &tls.Config{RootCAs: pool}}
	if r, e := c.Probe(t.Context(), addr); e != nil || !r.SMTPUTF8 || !r.TLS {
		t.Fatal(r, e)
	}
	const utf = "Subject: Зв'язок\r\n\r\nbody\r\n"
	for _, tc := range []struct {
		sender, to, body string
		force, want      bool
	}{
		{"", "user@приклад.укр", raw, false, false},
		{"", "a@host.test", "Subject: plain\r\n\r\nВітаю\r\n", false, false},
		{"", "ім'я@приклад.укр", raw, false, true},
		{"марія@host.test", "a@host.test", raw, false, true},
		{"", "a@host.test", utf, false, true},
		{"", "a@host.test", raw, true, true},
	} {
		c.RequireSMTPUTF8 = tc.force
		if r, e := c.Deliver(t.Context(), addr, tc.sender, tc.to, []byte(tc.body)); e != nil || !r.SMTPUTF8 {
			t.Fatal(r, e)
		}
		if env := <-out; env.SMTPUTF8 != tc.want || env.From != Mailbox(tc.sender) || env.To[0] != Mailbox(tc.to) {
			t.Fatal(env)
		}
	}
	c.RequireSMTPUTF8 = false
	s.SMTPUTF8 = false
	var attempted = make(chan bool, 2)
	s.Handler.Sender = func(context.Context, Envelope) error { attempted <- true; return nil }
	result, e := c.Deliver(t.Context(), start(t, s), "me@org.test", "you@site.test", []byte(utf))
	if !errors.Is(e, ErrSMTPUTF8Required) || result.Stage != "smtputf8" || result.Unknown || result.SMTPUTF8 || len(attempted) != 0 {
		t.Fatal("unexpected transport downgrade", result, e)
	}
	if _, e = c.Deliver(t.Context(), addr, "", "a@b.test", []byte("Subject: \xff\r\n\r\nx\r\n")); !errors.Is(e, ErrInvalidUTF8) {
		t.Fatal(e)
	}
}

func FuzzMailbox(f *testing.F) {
	for _, s := range []string{"а@приклад.укр", "example@test.test", "a..b@site.test", "A@bücher.example", "mail@\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v := Mailbox(s)
		if v == "" {
			return
		}
		local, h, _ := strings.Cut(v, "@")
		if !ValidDomain(h) || Mailbox(v) != v || len(v) > 254 || !strings.HasPrefix(s, local+"@") {
			t.Fatalf("%q -> %q", s, v)
		}
		// Every octet of a valid mailbox can be escaped in xtext.
		var b strings.Builder
		for i := range len(v) {
			fmt.Fprintf(&b, "+%02X", v[i])
		}
		if !validAuthParam(b.String()) {
			t.Fatalf("AUTH rejected the encoded mailbox %q", v)
		}
	})
}
