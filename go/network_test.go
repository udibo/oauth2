package oauth2

import (
	"net/netip"
	"testing"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestPrivateAddressVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name    string
			Address string
			Public  bool
		}
	}
	testvectors.Load(t, "../conformance/vectors", "private-address", &v)
	for _, row := range v.Cases {
		t.Run(row.Name, func(t *testing.T) {
			if got := publicPeer(netip.MustParseAddr(row.Address)); got != row.Public {
				t.Fatalf("publicPeer(%s) = %v", row.Address, got)
			}
		})
	}
}

func TestPublicPeers(t *testing.T) {
	for _, v := range []string{"127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.1.2", "100.64.1.2", "10.1.1.1", "192.168.1.2", "2001:db8::1", "fc00::1", "224.0.1.2", "0.0.0.0", "240.0.0.1", "64:ff9b::7f00:1"} {
		if publicPeer(netip.MustParseAddr(v)) {
			t.Errorf("accepted %s", v)
		}
	}
	for _, v := range []string{"1.1.1.1", "2606:4700:4700::1111"} {
		if !publicPeer(netip.MustParseAddr(v)) {
			t.Errorf("refused %s", v)
		}
	}
}
func TestRefreshChallenges(t *testing.T) {
	for _, tc := range []struct {
		h    string
		want bool
	}{
		{`Bearer error="invalid_token"`, true}, {`Bearer realm="resource", error="invalid_token"`, true}, {`Basic realm="x", Bearer error=invalid_token`, true},
		{`Bearer error="insufficient_scope"`, false}, {`Basic error="invalid_token"`, false}, {`Bearer realm="error=invalid_token, xyz"`, false}, {`Bearer realm="x", Basic error="invalid_token"`, false},
	} {
		if reportsInvalidToken([]string{tc.h}, "Bearer") != tc.want {
			t.Errorf("unexpected decision for %q", tc.h)
		}
	}
}
