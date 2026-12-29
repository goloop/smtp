package smtp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"time"
	"unicode/utf8"
)

// Receive a complete, unambiguous transaction before calling application
// code. A handler cannot accidentally persist a prefix on an invalid stream.
func (c *session) data(parent context.Context) bool {
	defer c.reset()
	f, err := os.CreateTemp(c.TempDir, "smtp-*")
	if err != nil {
		return c.reply(452, "4.3.1 Insufficient storage")
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if !c.reply(354, "End data with <CRLF>.<CRLF>") {
		return false
	}
	ctx, done := context.WithTimeout(parent, c.DataTimeout)
	defer done()
	_ = c.conn.SetDeadline(time.Now().Add(c.DataTimeout))
	writer := bufio.NewWriterSize(f, 32<<10)
	var size int64
	header := true
	var needsUTF8, invalid bool
	for {
		line, err := readLine(c.rd, 1001)
		if err != nil {
			if errors.Is(err, errLine) {
				return c.refuse(554, "5.6.0 Invalid message line")
			}
			return false
		}
		if len(line) > 0 && line[0] == '.' {
			if len(line) == 1 {
				break
			}
			line = line[1:]
		}
		if len(line) > 998 {
			return c.refuse(554, "5.6.0 Line too long")
		}
		if header {
			if len(line) == 0 {
				header = false
			} else if bytes.IndexFunc(line, high) >= 0 {
				needsUTF8 = true
				invalid = invalid || !utf8.Valid(line)
			}
		}
		size += int64(len(line) + 2)
		if size > c.MaxBytes {
			return c.refuse(552, "5.3.4 Message too large")
		}
		if _, err = writer.Write(line); err == nil {
			_, err = writer.WriteString("\r\n")
		}
		if err != nil {
			c.reply(452, "4.3.1 Insufficient storage")
			return false
		}
	}
	if invalid {
		return c.reply(554, "5.6.0 Invalid UTF-8 in header")
	}
	if needsUTF8 && !c.env.SMTPUTF8 {
		return c.reply(554, "5.6.9 SMTPUTF8 required for message headers")
	}
	if err := writer.Flush(); err != nil {
		return c.fail(err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return c.fail(err)
	}
	if err := c.Handler.Data(ctx, c.env, f); err != nil {
		return c.fail(err)
	}
	return c.reply(250, "2.0.0 Accepted")
}

func high(r rune) bool { return r >= utf8.RuneSelf }

// refuse ends a session in the middle of DATA. The peer is usually still
// sending, and a close with unread input resets the connection before the
// peer can read the refusal. The server therefore ends its own side and
// discards a bounded amount of input for a short time. It always returns
// false.
func (c *session) refuse(code int, text string) bool {
	c.reply(code, text)
	_ = c.conn.SetDeadline(time.Now().Add(30 * time.Second))
	if half, ok := c.conn.(interface{ CloseWrite() error }); ok {
		_ = half.CloseWrite()
	}
	_, _ = io.CopyN(io.Discard, c.rd, c.MaxBytes)
	return false
}
