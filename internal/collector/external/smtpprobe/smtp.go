package smtpprobe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits on what the probe reads from a server it does not trust. RFC 5321
// §4.5.3.1 allows reply lines of 512 bytes; extensions send longer ones.
const (
	maxLine  = 2048
	maxLines = 128
)

// reply is one SMTP reply: its code and the text of each line.
type reply struct {
	code  int
	lines []string
}

// readReply reads one possibly multi-line reply (RFC 5321 §4.2).
func readReply(r *bufio.Reader) (reply, error) {
	var out reply
	for range maxLines {
		line, err := readLine(r)
		if err != nil {
			return reply{}, err
		}
		if len(line) < 3 || (len(line) > 3 && line[3] != ' ' && line[3] != '-') {
			return reply{}, fmt.Errorf("not an SMTP reply: %q", clip(line))
		}
		code := 0
		for _, c := range []byte(line[:3]) {
			if c < '0' || c > '9' {
				return reply{}, fmt.Errorf("not an SMTP reply: %q", clip(line))
			}
			code = code*10 + int(c-'0')
		}
		if len(out.lines) > 0 && code != out.code {
			return reply{}, fmt.Errorf("reply code changes from %d to %d", out.code, code)
		}
		out.code = code
		text := ""
		if len(line) > 4 {
			text = line[4:]
		}
		out.lines = append(out.lines, text)
		if len(line) == 3 || line[3] == ' ' {
			return out, nil
		}
	}
	return reply{}, fmt.Errorf("reply longer than %d lines", maxLines)
}

func readLine(r *bufio.Reader) (string, error) {
	var b strings.Builder
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(b.String(), "\r"), nil
		}
		if b.Len() >= maxLine {
			return "", fmt.Errorf("reply line longer than %d bytes", maxLine)
		}
		b.WriteByte(c)
	}
}

// clip shortens a line for an error message.
func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

var errNoStartTLS = errors.New("STARTTLS is not offered")

// hello reads the greeting and sends EHLO. It reports whether the server
// lists the STARTTLS extension (RFC 3207).
func hello(rw io.ReadWriter, r *bufio.Reader, name string) (bool, error) {
	greeting, err := readReply(r)
	if err != nil {
		return false, fmt.Errorf("read greeting: %w", err)
	}
	if greeting.code != 220 {
		return false, fmt.Errorf("greeting is %d %s", greeting.code, clip(strings.Join(greeting.lines, " ")))
	}
	if _, err := io.WriteString(rw, "EHLO "+name+"\r\n"); err != nil {
		return false, fmt.Errorf("send EHLO: %w", err)
	}
	ehlo, err := readReply(r)
	if err != nil {
		return false, fmt.Errorf("read the reply to EHLO: %w", err)
	}
	if ehlo.code != 250 {
		return false, fmt.Errorf("EHLO answered %d %s", ehlo.code, clip(strings.Join(ehlo.lines, " ")))
	}
	for _, line := range ehlo.lines[1:] { // the first line is the server's name
		if keyword, _, _ := strings.Cut(line, " "); strings.EqualFold(keyword, "STARTTLS") {
			return true, nil
		}
	}
	return false, nil
}

// startTLS runs the dialogue up to the point where the TLS handshake starts.
func startTLS(rw io.ReadWriter, name string) error {
	r := bufio.NewReader(rw)
	offered, err := hello(rw, r, name)
	if err != nil {
		return err
	}
	if !offered {
		return errNoStartTLS
	}
	if _, err := io.WriteString(rw, "STARTTLS\r\n"); err != nil {
		return fmt.Errorf("send STARTTLS: %w", err)
	}
	ready, err := readReply(r)
	if err != nil {
		return fmt.Errorf("read the reply to STARTTLS: %w", err)
	}
	if ready.code != 220 {
		return fmt.Errorf("STARTTLS answered %d %s", ready.code, clip(strings.Join(ready.lines, " ")))
	}
	// A server that sends more before the handshake is broken or hostile
	// (command injection, CVE-2011-0411); the bytes are not handed to TLS.
	if r.Buffered() > 0 {
		return errors.New("the server sent data after its reply to STARTTLS")
	}
	return nil
}
