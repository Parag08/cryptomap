package tlsprobe

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestPublicSites is the manual check recorded in test/golden/public-sites.md.
// It is skipped unless CRYPTOMAP_TEST_PUBLIC_HOSTS lists hosts, because it
// connects to servers we do not own (a handful of ordinary handshakes each):
//
//	CRYPTOMAP_TEST_PUBLIC_HOSTS=www.cloudflare.com,example.org go test -run TestPublicSites -v ./internal/collector/external/tlsprobe/
func TestPublicSites(t *testing.T) {
	hosts := os.Getenv("CRYPTOMAP_TEST_PUBLIC_HOSTS")
	if hosts == "" {
		t.Skip("set CRYPTOMAP_TEST_PUBLIC_HOSTS to run")
	}
	d := deps(t)
	d.Scan.RatePerHost = 2 // the shipped default
	p, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Println("| Host | Negotiated | Groups supported | Versions | Chain |")
	fmt.Println("|---|---|---|---|---|")
	for _, host := range strings.Split(hosts, ",") {
		target := (&server{port: 443}).target(host)
		r := collect(t, p, target)
		if len(r.observations) == 0 {
			fmt.Printf("| %s | error: %v | | | |\n", host, r.errors)
			continue
		}
		h := r.handshake(t)
		negotiated := "none"
		if n := h.DefaultNegotiation; n != nil {
			negotiated = n.Version + " " + n.Group
		}
		chain := "valid"
		if h.ChainError != "" {
			chain = h.ChainError
		}
		fmt.Printf("| %s | %s | %s | %s | %s (%d certificates) |\n", host, negotiated,
			strings.Join(h.GroupsSupported, ", "), strings.Join(h.VersionsSupported, ", "), chain, len(r.certificates(t)))
	}
}
