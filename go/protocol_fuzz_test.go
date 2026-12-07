package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/udibo/oauth2/go"
)

func FuzzVerifyJWT(f *testing.F) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	public := jose.JSONWebKey{Key: &key.PublicKey, KeyID: "k", Algorithm: "ES256", Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: "k"}}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		f.Fatal(err)
	}
	signed, err := signer.Sign([]byte(`{"sub":"user","exp":4102444800}`))
	if err != nil {
		f.Fatal(err)
	}
	valid, err := signed.CompactSerialize()
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []string{valid, "", "a.b.c", "eyJhbGciOiJub25lIn0.e30.", valid + "x", strings.Replace(valid, ".", "..", 1)} {
		f.Add(seed)
	}
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	f.Fuzz(func(t *testing.T, compact string) {
		claims, err := oauth2.VerifyJWT(compact, public, oauth2.JWTVerificationOptions{Clock: clock})
		if err != nil {
			t.Fatalf("a malformed token must answer nil claims, not an error: %v", err)
		}
		if claims != nil && compact != valid {
			t.Fatalf("accepted a spelling of the token other than the signed one: %q", compact)
		}
		_, _ = oauth2.VerifyJWT(compact, public, oauth2.JWTVerificationOptions{Clock: clock, Type: "at+jwt", RequireExpiry: true})
	})
}

func FuzzDPoPProof(f *testing.F) {
	for _, seed := range []string{"", "a.b.c", "eyJ0eXAiOiJkcG9wK2p3dCIsImFsZyI6IkVTMjU2IiwiandrIjp7fX0.e30.AAAA", strings.Repeat("A", 4096)} {
		f.Add(seed)
	}
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	f.Fuzz(func(t *testing.T, proof string) {
		v := oauth2.DPoPVerifier{Clock: clock, Replay: oauth2.NewMemoryDPoPReplayStore(clock)}
		if _, err := v.Verify(t.Context(), proof, "GET", "https://api.example.com/resource", "token", ""); err == nil {
			t.Fatalf("accepted an unsigned or forged proof: %q", proof)
		}
	})
}

func FuzzRedirectURI(f *testing.F) {
	for _, seed := range []string{"https://a.app.example.com/callback", "http://127.0.0.1:8080/callback", "https://evil.example/callback", "https://a.app.example.com.evil/callback", "https://*.app.example.com/callback", "https://a.app.example.com/callback#x", "https://user@a.app.example.com/callback", "http://[::1]/callback", "https://0.App.eXAMple.Com/callback", ""} {
		f.Add(seed)
	}
	registered := []string{"https://*.app.example.com/callback", "http://127.0.0.1/callback"}
	f.Fuzz(func(t *testing.T, candidate string) {
		_ = oauth2.CheckRedirectURIPattern(candidate, oauth2.IsPublicSuffix)
		entry, ok := oauth2.MatchRedirectURI(registered, candidate, oauth2.IsPublicSuffix)
		if !ok {
			return
		}
		u, err := url.Parse(candidate)
		if err != nil || u.Path != "/callback" || u.User != nil || u.Fragment != "" {
			t.Fatalf("matched %q to %q", candidate, entry)
		}
		host := strings.ToLower(u.Hostname())
		switch entry {
		case registered[0]:
			if u.Scheme != "https" || !strings.HasSuffix(host, ".app.example.com") {
				t.Fatalf("wildcard matched %q", candidate)
			}
		case registered[1]:
			if u.Scheme != "http" || host != "127.0.0.1" {
				t.Fatalf("loopback matched %q", candidate)
			}
		default:
			t.Fatalf("matched an unregistered entry %q", entry)
		}
	})
}
