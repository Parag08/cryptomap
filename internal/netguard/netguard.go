// Package netguard enforces outbound network boundaries for server-side
// requests and probes, refusing connections to non-public IP addresses after
// DNS resolution to prevent SSRF and DNS rebinding.
package netguard

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
)

// ErrNonPublic is returned when a resolved destination address is not a public
// global unicast IP (loopback, RFC 1918, link-local/IMDS, ULA, or CGNAT).
var ErrNonPublic = errors.New("not a public address")

// cgnat is the shared address space of RFC 6598, and nat64 is the well-known
// IPv6 NAT64 translation prefix (RFC 6052) that can reach internal IPv4 hosts
// such as IMDS on dual-stack VPCs.
var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
)

// PublicAddrPort refuses any host:port whose IP is not a public global unicast
// address. IPv4-mapped IPv6 addresses are unmapped before checking.
func PublicAddrPort(address string) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: address %q: %w", ErrNonPublic, address, err)
	}
	ip := ap.Addr().Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || cgnat.Contains(ip) || nat64.Contains(ip) {
		return fmt.Errorf("%w: %s", ErrNonPublic, ip)
	}
	return nil
}

// PublicControl is a net.Dialer.Control hook that rejects non-public
// destinations after DNS resolution, preventing SSRF and DNS rebinding.
func PublicControl(_, address string, _ syscall.RawConn) error {
	return PublicAddrPort(address)
}
