package oauth2

import (
	"errors"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestPrivateAddressVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name    string
			URL     string
			Address string
			Public  bool
		}
	}
	testvectors.Load(t, "../conformance/vectors", "private-address", &v)
	for _, row := range v.Cases {
		t.Run(row.Name, func(t *testing.T) {
			u, err := url.Parse(row.URL)
			if err != nil {
				t.Fatal(err)
			}
			dialed, ok, err := whatwgIPv4(u.Hostname())
			if !ok {
				dialed, err = netip.ParseAddr(u.Hostname())
			}
			if err != nil || dialed != netip.MustParseAddr(row.Address) {
				t.Fatalf("%s dials %v (%v), want %s", row.URL, dialed, err, row.Address)
			}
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

func TestPrivateNetworkRefusalIsIdentifiable(t *testing.T) {
	client, err := NewDirectClient(DirectClientOptions{Issuer: "https://127.0.0.1", ClientID: "public", Clock: time.Now, DisallowPrivateNetwork: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Discover(t.Context()); !errors.Is(err, ErrPrivateNetworkRefused) {
		t.Fatalf("private destination: %v", err)
	}
}

func TestNumericHostsAreDialedAsTheAddressTheyName(t *testing.T) {
	for _, host := range []string{"2130706433", "0x7f.1", "0177.0.0.1", "127.1.", "08", "1.2.3.4.5", "256.0.0.1", "0x100000000"} {
		client, err := NewDirectClient(DirectClientOptions{Issuer: "https://" + host, ClientID: "public", Clock: time.Now, DisallowPrivateNetwork: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Discover(t.Context()); !errors.Is(err, ErrPrivateNetworkRefused) {
			t.Errorf("%s: %v", host, err)
		}
	}
	for _, host := range []string{"example.com", "foo.0xzz", "localhost"} {
		if _, ok, err := whatwgIPv4(host); ok || err != nil {
			t.Errorf("%s read as a number", host)
		}
	}
}

func TestWhatwgIPv4EmptyAndBareHexParts(t *testing.T) {
	for host, want := range map[string]string{"0x": "0.0.0.0", "1.0x": "1.0.0.0", "0x.0x.0x.0x": "0.0.0.0"} {
		if got, ok, err := whatwgIPv4(host); !ok || err != nil || got != netip.MustParseAddr(want) {
			t.Error(host, got, ok, err)
		}
	}
	for _, host := range []string{"1..2", "1.2.3.4.5", "."} {
		if _, ok, err := whatwgIPv4(host); ok && err == nil {
			t.Error("accepted", host)
		}
	}
}
