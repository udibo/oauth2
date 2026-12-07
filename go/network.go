package oauth2

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
)

// ErrPrivateNetworkRefused identifies a connection blocked by DisallowPrivateNetwork.
var ErrPrivateNetworkRefused = errors.New("non-public network destination")

var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20"),
}

var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func publicPeer(addr netip.Addr) bool {
	addr = addr.Unmap()
	if nat64.Contains(addr) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	// IPv6 public Internet destinations fall within global unicast 2000::/3.
	if addr.Is6() && addr.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, p := range specialNetworks {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func publicTransport() *http.Transport {
	dialer := &net.Dialer{ControlContext: func(_ context.Context, _, address string, _ syscall.RawConn) error {
		target, err := netip.ParseAddrPort(address)
		if err != nil || !publicPeer(target.Addr()) {
			return ErrPrivateNetworkRefused
		}
		return nil
	}}
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if addr, ok, err := whatwgIPv4(host); err != nil {
			return nil, err
		} else if ok {
			address = net.JoinHostPort(addr.String(), port)
		}
		return dialer.DialContext(ctx, network, address)
	}
	return &http.Transport{DialContext: dial, ForceAttemptHTTP2: true}
}

// whatwgIPv4 reads host the way a WHATWG URL parser does: a host whose last
// label is a number is an IPv4 address in decimal, octal or hex parts, or no
// valid host at all. ok is false for a name that is not numeric.
func whatwgIPv4(host string) (addr netip.Addr, ok bool, err error) {
	if strings.Contains(host, ":") {
		return netip.Addr{}, false, nil
	}
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if _, numeric := ipv4Part(last); !numeric && !isDecimal(last) {
		return netip.Addr{}, false, nil
	}
	if len(parts) > 4 {
		return netip.Addr{}, true, ErrPrivateNetworkRefused
	}
	var value uint64
	for i, part := range parts {
		n, valid := ipv4Part(part)
		limit := uint64(255)
		if i == len(parts)-1 {
			limit = 1<<(8*(5-len(parts))) - 1
		}
		if !valid || n > limit {
			return netip.Addr{}, true, ErrPrivateNetworkRefused
		}
		if i == len(parts)-1 {
			value = value<<(8*(5-len(parts))) | n
		} else {
			value = value<<8 | n
		}
	}
	return netip.AddrFrom4([4]byte{byte(value >> 24), byte(value >> 16), byte(value >> 8), byte(value)}), true, nil
}

func isDecimal(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func ipv4Part(s string) (uint64, bool) {
	base := 10
	switch {
	case len(s) >= 2 && (s[:2] == "0x" || s[:2] == "0X"):
		s, base = s[2:], 16
		if s == "" {
			return 0, true
		}
	case len(s) > 1 && s[0] == '0':
		s, base = s[1:], 8
	case s == "":
		return 0, false
	}
	n, err := strconv.ParseUint(s, base, 64)
	if err != nil || n > 1<<32 {
		return 0, false
	}
	return n, true
}
