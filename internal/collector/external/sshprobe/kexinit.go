package sshprobe

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Limits of the SSH transport (RFC 4253). They bound what the probe reads
// from a server it does not trust.
const (
	// maxBannerLine: the identification string is at most 255 bytes with its
	// CR LF (§4.2).
	maxBannerLine = 255
	// maxPreamble bounds the lines a server may send before its
	// identification string (§4.2 sets no limit).
	maxPreamble = 16 * 1024
	// maxPacket: implementations must accept packets of 35000 bytes (§6.1);
	// no server sends a larger KEXINIT.
	maxPacket = 35000
	// minPacket: a packet is at least 16 bytes, of which 4 are the length (§6).
	minPacket = 12

	msgKexInit = 20 // SSH_MSG_KEXINIT (§12)
	cookieLen  = 16
)

// KexInit is the name-lists of an SSH_MSG_KEXINIT message (RFC 4253 §7.1)
// that the inventory keeps.
type KexInit struct {
	Kex        []string
	HostKey    []string
	CiphersC2S []string
	MACsC2S    []string
}

// readBanner returns the server's identification string without its line
// ending. Lines before it that do not start with "SSH-" are skipped.
func readBanner(r *bufio.Reader) (string, error) {
	read := 0
	for {
		line, err := readLine(r, maxBannerLine)
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
		}
		if read += len(line) + 1; read > maxPreamble {
			return "", errors.New("no SSH identification string in the first 16 KiB")
		}
	}
}

// readLine reads one line of at most limit bytes and strips its ending.
func readLine(r *bufio.Reader, limit int) (string, error) {
	var b strings.Builder
	for {
		c, err := r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(b.String(), "\r"), nil
		}
		if b.Len() >= limit {
			return "", fmt.Errorf("line longer than %d bytes", limit)
		}
		b.WriteByte(c)
	}
}

// readPacket reads one unencrypted binary packet (RFC 4253 §6) and returns
// its payload.
func readPacket(r io.Reader) ([]byte, error) {
	var head [5]byte // uint32 packet_length, byte padding_length
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(head[:4])
	padding := uint32(head[4])
	if length < minPacket || length > maxPacket {
		return nil, fmt.Errorf("packet length %d is outside %d to %d", length, minPacket, maxPacket)
	}
	if padding+1 > length {
		return nil, fmt.Errorf("padding of %d bytes does not fit a packet of %d", padding, length)
	}
	rest := make([]byte, length-1)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return rest[:length-1-padding], nil
}

// ParseKexInit parses the payload of an SSH_MSG_KEXINIT packet.
func ParseKexInit(payload []byte) (KexInit, error) {
	if len(payload) < 1+cookieLen {
		return KexInit{}, errors.New("payload too short for SSH_MSG_KEXINIT")
	}
	if payload[0] != msgKexInit {
		return KexInit{}, fmt.Errorf("message type %d, want SSH_MSG_KEXINIT (%d)", payload[0], msgKexInit)
	}
	rest := payload[1+cookieLen:]
	// kex, server host key, encryption c2s and s2c, mac c2s and s2c,
	// compression c2s and s2c, languages c2s and s2c.
	var lists [10][]string
	for i := range lists {
		if len(rest) < 4 {
			return KexInit{}, fmt.Errorf("name-list %d is cut short", i+1)
		}
		n := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return KexInit{}, fmt.Errorf("name-list %d claims %d bytes, %d remain", i+1, n, len(rest))
		}
		names, err := nameList(rest[:n])
		if err != nil {
			return KexInit{}, fmt.Errorf("name-list %d: %w", i+1, err)
		}
		lists[i], rest = names, rest[n:]
	}
	if len(rest) < 5 { // boolean first_kex_packet_follows, uint32 reserved
		return KexInit{}, errors.New("SSH_MSG_KEXINIT ends before first_kex_packet_follows")
	}
	return KexInit{Kex: lists[0], HostKey: lists[1], CiphersC2S: lists[2], MACsC2S: lists[4]}, nil
}

// nameList splits a comma-separated list of names (RFC 4251 §5): printable
// US-ASCII, no empty name.
func nameList(b []byte) ([]string, error) {
	names := []string{}
	if len(b) == 0 {
		return names, nil
	}
	for _, c := range b {
		if c <= ' ' || c >= 0x7f {
			return nil, fmt.Errorf("byte 0x%02x is not allowed in a name", c)
		}
	}
	for name := range strings.SplitSeq(string(b), ",") {
		if name == "" {
			return nil, errors.New("empty name")
		}
		names = append(names, name)
	}
	return names, nil
}
