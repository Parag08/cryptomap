package netguard_test

import (
	"errors"
	"testing"

	"github.com/Parag08/cryptomap/internal/netguard"
)

func TestPublicAddrPort(t *testing.T) {
	cases := []struct {
		name string
		addr string
		want bool // true = allowed public address
	}{
		{"public ipv4", "93.184.216.34:443", true},
		{"public ipv6", "[2606:2800:220:1:248:1893:25c8:1946]:443", true},
		{"ipv4 loopback", "127.0.0.1:443", false},
		{"ipv6 loopback", "[::1]:443", false},
		{"ipv4-mapped loopback", "[::ffff:127.0.0.1]:443", false},
		{"rfc1918 10/8", "10.0.0.1:443", false},
		{"rfc1918 172.16/12", "172.16.5.10:22", false},
		{"rfc1918 192.168/16", "192.168.1.1:25", false},
		{"cloud imds link-local", "169.254.169.254:80", false},
		{"ipv6 link-local", "[fe80::1]:443", false},
		{"ipv6 ula", "[fd00::1]:443", false},
		{"cgnat rfc6598", "100.64.0.1:443", false},
		{"unspecified ipv4", "0.0.0.0:443", false},
		{"unspecified ipv6", "[::]:443", false},
		{"multicast", "224.0.0.1:443", false},
		{"malformed", "not-an-addr", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := netguard.PublicAddrPort(tc.addr)
			if tc.want && err != nil {
				t.Fatalf("PublicAddrPort(%q) = %v, want nil", tc.addr, err)
			}
			if !tc.want {
				if err == nil {
					t.Fatalf("PublicAddrPort(%q) = nil, want error", tc.addr)
				}
				if !errors.Is(err, netguard.ErrNonPublic) {
					t.Errorf("PublicAddrPort(%q) = %v, want ErrNonPublic", tc.addr, err)
				}
			}
		})
	}
}
