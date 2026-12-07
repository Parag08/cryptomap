package sshprobe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"
)

// kexPayload builds an SSH_MSG_KEXINIT payload from ten name-lists.
func kexPayload(lists ...string) []byte {
	b := append([]byte{msgKexInit}, make([]byte, cookieLen)...)
	for i := range 10 {
		s := ""
		if i < len(lists) {
			s = lists[i]
		}
		b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // test data
		b = append(b, s...)
	}
	return append(b, 0, 0, 0, 0, 0)
}

// packet wraps a payload in an unencrypted binary packet.
func packet(payload []byte) []byte {
	padding := 8 - (5+len(payload))%8
	if padding < 4 {
		padding += 8
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+padding)) //nolint:gosec // test data
	b = append(b, byte(padding))
	b = append(b, payload...)
	return append(b, make([]byte, padding)...)
}

func TestParseKexInit(t *testing.T) {
	got, err := ParseKexInit(kexPayload(
		"mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,rsa-sha2-512",
		"chacha20-poly1305@openssh.com,aes256-ctr", "aes128-ctr",
		"hmac-sha2-256", "hmac-sha1", "none,zlib@openssh.com", "none", "", "",
	))
	if err != nil {
		t.Fatal(err)
	}
	want := KexInit{
		Kex:        []string{"mlkem768x25519-sha256", "curve25519-sha256"},
		HostKey:    []string{"ssh-ed25519", "rsa-sha2-512"},
		CiphersC2S: []string{"chacha20-poly1305@openssh.com", "aes256-ctr"},
		MACsC2S:    []string{"hmac-sha2-256"},
	}
	if !slices.Equal(got.Kex, want.Kex) || !slices.Equal(got.HostKey, want.HostKey) ||
		!slices.Equal(got.CiphersC2S, want.CiphersC2S) || !slices.Equal(got.MACsC2S, want.MACsC2S) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// An empty list is a list, not a missing field.
	empty, err := ParseKexInit(kexPayload())
	if err != nil || empty.Kex == nil || len(empty.Kex) != 0 {
		t.Errorf("empty lists: %+v, %v", empty, err)
	}
}

func TestParseKexInitRejects(t *testing.T) {
	good := kexPayload("curve25519-sha256", "ssh-ed25519", "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none")
	huge := append(append([]byte{msgKexInit}, make([]byte, cookieLen)...), 0xff, 0xff, 0xff, 0xff)
	for name, tc := range map[string]struct {
		payload []byte
		want    string
	}{
		"empty":             {nil, "too short"},
		"short cookie":      {good[:10], "too short"},
		"another message":   {append([]byte{1}, good[1:]...), "message type 1"},
		"list cut short":    {good[:1+cookieLen+2], "name-list 1 is cut short"},
		"length past end":   {huge, "name-list 1 claims 4294967295 bytes"},
		"missing trailer":   {good[:len(good)-5], "first_kex_packet_follows"},
		"empty name":        {kexPayload("a,,b"), "empty name"},
		"trailing comma":    {kexPayload("a,"), "empty name"},
		"control character": {kexPayload("a\x00b"), "0x00 is not allowed"},
		"non-ASCII":         {kexPayload("a", "caf\xc3\xa9"), "name-list 2"},
	} {
		if _, err := ParseKexInit(tc.payload); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

func TestReadPacket(t *testing.T) {
	payload := kexPayload("curve25519-sha256")
	got, err := readPacket(bytes.NewReader(packet(payload)))
	if err != nil || !bytes.Equal(got, payload) {
		t.Errorf("round trip: %v", err)
	}
	for name, tc := range map[string]struct {
		in   []byte
		want string
	}{
		"nothing":           {nil, "EOF"},
		"short header":      {[]byte{0, 0}, "EOF"},
		"too small":         {[]byte{0, 0, 0, 4, 0}, "outside"},
		"too large":         {[]byte{0xff, 0xff, 0xff, 0xff, 0}, "outside"},
		"padding beyond":    {append([]byte{0, 0, 0, 12, 200}, make([]byte, 11)...), "does not fit"},
		"body cut short":    {packet(payload)[:20], "EOF"},
		"encrypted-looking": {[]byte("\x8a\x11\x93\x00\x00"), "outside"},
		"an HTTP reply":     {[]byte("HTTP/1.1 400 Bad Request\r\n"), "outside"},
	} {
		if _, err := readPacket(bytes.NewReader(tc.in)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, tc.want)
		}
	}
}

func TestReadBanner(t *testing.T) {
	for name, tc := range map[string]struct{ in, want, err string }{
		"plain":         {"SSH-2.0-OpenSSH_9.9\r\n", "SSH-2.0-OpenSSH_9.9", ""},
		"bare LF":       {"SSH-2.0-dropbear\n", "SSH-2.0-dropbear", ""},
		"with comment":  {"SSH-2.0-OpenSSH_9.9 Debian-3\r\nrest", "SSH-2.0-OpenSSH_9.9 Debian-3", ""},
		"preamble":      {"Welcome\r\nto this host\r\nSSH-2.0-x\r\n", "SSH-2.0-x", ""},
		"closed":        {"", "", "EOF"},
		"no line end":   {"SSH-2.0-x", "", "EOF"},
		"line too long": {"SSH-2.0-" + strings.Repeat("x", 300) + "\r\n", "", "longer than 255"},
		"never SSH":     {strings.Repeat("220 mail.example.com ESMTP\r\n", 1000), "", "no SSH identification string"},
	} {
		got, err := readBanner(bufio.NewReader(strings.NewReader(tc.in)))
		if got != tc.want || (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: got %q, %v; want %q, error %q", name, got, err, tc.want, tc.err)
		}
	}
}

// FuzzParseKexInit: whatever a server sends, parsing a packet returns lists
// of non-empty printable names or an error, and never panics. CI runs it for
// 30 s (make fuzz).
func FuzzParseKexInit(f *testing.F) {
	f.Add(packet(kexPayload("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes256-ctr", "aes256-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none")))
	f.Add(packet(kexPayload()))
	f.Add(packet(kexPayload("a,,b")))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0})
	f.Add([]byte{0, 0, 0, 12, 200, 20})
	f.Add([]byte("SSH-2.0-OpenSSH_9.9\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		payload, err := readPacket(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(payload) > maxPacket {
			t.Fatalf("payload of %d bytes from a packet", len(payload))
		}
		k, err := ParseKexInit(payload)
		if err != nil {
			return
		}
		for _, list := range [][]string{k.Kex, k.HostKey, k.CiphersC2S, k.MACsC2S} {
			if list == nil {
				t.Fatal("nil list without an error")
			}
			for _, name := range list {
				if name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == ',' }) {
					t.Fatalf("name %q accepted", name)
				}
			}
		}
	})
}
