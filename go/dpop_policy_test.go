package oauth2_test

import (
	"context"
	"crypto"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDPoPWindowAndNonceScope(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	target := oauth2.DPoPProofTarget{Method: "GET", URL: "https://resource.example/api", AccessToken: "access", BoundThumbprint: key.Thumbprint()}
	age, future := 2*time.Minute, time.Duration(0)
	var requiredFor oauth2.Client
	v := oauth2.DPoPVerifier{Clock: clock, Replay: oauth2.NewMemoryDPoPReplayStore(clock), Policy: oauth2.DPoPProofPolicy{MaxAge: &age, MaxFuture: &future, NonceRequired: func(_ context.Context, c oauth2.Client) (bool, error) { requiredFor = c; return c == nil, nil }}, Nonce: func(_ context.Context, raw string) (bool, string, error) { return raw == "nonce", "nonce", nil }}
	sign := func(offset time.Duration, nonce string) string {
		p, e := key.Proof(func() time.Time { return now.Add(offset) }, target.Method, target.URL, target.AccessToken, nonce)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	for _, tc := range []struct {
		offset      time.Duration
		nonce, code string
	}{{-age - time.Second, "nonce", "invalid_dpop_proof"}, {time.Second, "nonce", "invalid_dpop_proof"}, {-age, "", "use_dpop_nonce"}, {-age, "nonce", ""}} {
		raw := sign(tc.offset, tc.nonce)
		proof, e := v.VerifyProof(t.Context(), raw, target)
		if tc.code != "" {
			if e == nil || oauth2.ProtocolError(e).Code() != tc.code || proof != nil {
				t.Fatal(tc, e)
			}
			continue
		}
		if e != nil || proof == nil || !proof.PublicKey.IsPublic() {
			t.Fatal(tc, e)
		}
		thumb, e := proof.PublicKey.Thumbprint(crypto.SHA256)
		if e != nil || proof.Thumbprint != key.Thumbprint() || base64.RawURLEncoding.EncodeToString(thumb) != proof.Thumbprint {
			t.Fatal(e)
		}
		if _, e = v.VerifyProof(t.Context(), raw, target); e == nil {
			t.Fatal("replay accepted at inclusive age boundary")
		}
	}
	target.Client = registeredClient("public")
	if _, e := v.VerifyProof(t.Context(), sign(0, ""), target); e != nil || requiredFor != target.Client {
		t.Fatal("client selection", e)
	}
	algs := oauth2.DPoPSigningAlgorithms()
	algs[0] = "none"
	if oauth2.DPoPSigningAlgorithms()[0] != "ES256" {
		t.Fatal("mutable metadata")
	}
}

func TestResourceDPoPNonceChallenge(t *testing.T) {
	clock := func() time.Time { return time.Unix(100, 0) }
	key, e := oauth2.NewDPoPKey()
	if e != nil {
		t.Fatal(e)
	}
	const origin = "https://resource.example"
	reader := routeReader(func(context.Context, string) (*oauth2.Token, error) {
		return &oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: registeredClient("client")}, Confirmation: &oauth2.Confirmation{Thumbprint: key.Thumbprint()}}}, nil
	})
	age := time.Second
	o := oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Tokens: reader, Origin: origin}, Clock: clock, Nonce: func(_ context.Context, n string) (bool, string, error) {
		return n == "server-value", "server-value", nil
	}, ProofPolicy: oauth2.DPoPProofPolicy{MaxAge: &age}}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	if _, e := oauth2.NewResourceHandler(o, next); e == nil {
		t.Fatal("nonce policy without replay store")
	}
	o.Replay = oauth2.NewMemoryDPoPReplayStore(clock)
	h, e := oauth2.NewResourceHandler(o, next)
	if e != nil {
		t.Fatal(e)
	}
	age = -time.Second // Handler owns its configuration.
	for _, nonce := range []string{"", "server-value"} {
		p, e := key.Proof(clock, "GET", origin+"/api", "access", nonce)
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest("GET", "/api", nil)
		r.Header.Set("Authorization", "DPoP access")
		r.Header.Set("DPoP", p)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if nonce == "" {
			if w.Code != 401 || w.Header().Get("DPoP-Nonce") != "server-value" || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="use_dpop_nonce"`) {
				t.Fatal(w.Code, w.Header(), w.Body.String())
			}
		} else if w.Code != 204 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
}
