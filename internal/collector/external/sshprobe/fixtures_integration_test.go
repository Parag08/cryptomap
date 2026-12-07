//go:build integration

package sshprobe

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Parag08/cryptomap/internal/model/payload"
)

// These tests scan the OpenSSH fixtures of test/fixtures (start them with
// `make fixtures-up`). The expectations are the tables in
// test/fixtures/README.md.

func fixture(t *testing.T, portVar, defaultPort string) payload.SSHKexInit {
	t.Helper()
	port, err := strconv.Atoi(cmp.Or(os.Getenv(portVar), defaultPort))
	if err != nil {
		t.Fatal(err)
	}
	r := collect(t, port)
	if len(r.errors) != 0 || len(r.observations) != 1 {
		t.Fatalf("observations %d, errors %+v (start the fixtures with `make fixtures-up`)", len(r.observations), r.errors)
	}
	var p payload.SSHKexInit
	if err := json.Unmarshal(r.observations[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFixtureOpenSSHNew(t *testing.T) {
	p := fixture(t, "FIXTURE_OPENSSH_NEW_PORT", "18022")
	if !strings.HasPrefix(p.Banner, "SSH-2.0-OpenSSH_") {
		t.Errorf("banner %q", p.Banner)
	}
	// OpenSSH 9.9 and later offer the ML-KEM hybrid.
	for _, want := range []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"} {
		if !slices.Contains(p.Kex, want) {
			t.Errorf("kex %v lacks %s", p.Kex, want)
		}
	}
	if !slices.Contains(p.HostKey, "ssh-ed25519") || !slices.Contains(p.CiphersC2S, "chacha20-poly1305@openssh.com") || len(p.MACsC2S) == 0 {
		t.Errorf("host keys %v, ciphers %v, MACs %v", p.HostKey, p.CiphersC2S, p.MACsC2S)
	}
	for _, weak := range []string{"ssh-dss", "diffie-hellman-group1-sha1"} {
		if slices.Contains(p.Kex, weak) || slices.Contains(p.HostKey, weak) {
			t.Errorf("%s offered by the new fixture", weak)
		}
	}
}

func TestFixtureOpenSSHOld(t *testing.T) {
	p := fixture(t, "FIXTURE_OPENSSH_OLD_PORT", "18023")
	if p.Banner != "SSH-2.0-OpenSSH_7.7" {
		t.Errorf("banner %q", p.Banner)
	}
	if want := []string{"curve25519-sha256", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"}; !slices.Equal(p.Kex, want) {
		t.Errorf("kex %v, want %v", p.Kex, want)
	}
	if !slices.Contains(p.HostKey, "ssh-dss") || !slices.Contains(p.CiphersC2S, "aes128-cbc") || !slices.Contains(p.MACsC2S, "hmac-md5") {
		t.Errorf("host keys %v, ciphers %v, MACs %v", p.HostKey, p.CiphersC2S, p.MACsC2S)
	}
}
