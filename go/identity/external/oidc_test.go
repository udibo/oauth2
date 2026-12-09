package external

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestOIDCExternalSignIn(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithHeader("kid", "one"))
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	var idToken, userinfo atomic.Value
	userinfo.Store(`{"sub":"user","email":"new@example.org","iss":"https://wrong.example","name":"New"}`)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": server.URL, "token_endpoint": server.URL + "/token", "authorization_endpoint": server.URL + "/authorize", "jwks_uri": server.URL + "/keys", "userinfo_endpoint": server.URL + "/userinfo", "authorization_response_iss_parameter_supported": true})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), Algorithm: "ES256", KeyID: "one", Use: "sig"}}})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer access" {
			t.Error("userinfo authorization")
		}
		_, _ = w.Write([]byte(userinfo.Load().(string)))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.PostFormValue("code") != "code" || !oauth2.ValidVerifier(r.PostFormValue("code_verifier")) {
			t.Error("token exchange")
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "access", "token_type": "Bearer", "id_token": idToken.Load().(string)})
	})
	clock := func() time.Time { return time.Unix(1000, 0) }
	opt := OIDCOptions{ID: "test", Issuer: server.URL, ClientID: "rp", Clock: clock, Transport: server.Client().Transport}
	provider, err := NewOIDCProvider(opt)
	if err != nil {
		t.Fatal(err)
	}
	flow, err := NewFlow(Options{Provider: provider, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	start, err := flow.Start(t.Context(), StartOptions{RedirectURI: "https://app.example/cb"})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(start.URL)
	if u.Query().Get("nonce") != start.Transient.Nonce || u.Query().Get("code_challenge") != oauth2.S256Challenge(start.Transient.CodeVerifier.Expose()) {
		t.Fatal("OIDC auth URL")
	}
	q := url.Values{"state": {start.Transient.State}, "code": {"code"}}
	check := func(code ErrorCode) {
		t.Helper()
		_, err := flow.Finish(t.Context(), q, start.Transient)
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != code {
			t.Fatalf("got %v, want %v", err, code)
		}
	}
	check(InvalidCallback)
	q.Set("iss", "https://other.example")
	check(InvalidCallback)
	if calls.Load() != 0 {
		t.Fatal("code sent before issuer validation")
	}
	q.Set("iss", server.URL)
	claims := map[string]any{"iss": server.URL, "aud": []string{"rp", "another"}, "azp": "rp", "iat": 800, "exp": 1001, "nonce": start.Transient.Nonce, "sub": "user", "email": "signed@example.org", "email_verified": true}
	sign := func() {
		t.Helper()
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		val, err := sig.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		idToken.Store(val)
	}
	sign()
	profile, err := flow.Finish(t.Context(), q, start.Transient)
	if err != nil || profile.Subject != "user" || profile.Email != "new@example.org" || profile.EmailVerified || stringField(profile.Raw, "iss") != server.URL {
		t.Fatal(profile, err)
	}
	userinfo.Store(`{"sub":"other","email":"other@example.org","email_verified":true}`)
	check(ProviderError)
	userinfo.Store(`{"sub":"user"}`)
	claims["nonce"] = "other"
	sign()
	check(NonceMismatch)
	claims["nonce"] = start.Transient.Nonce
	claims["exp"] = 880
	sign()
	check(ProviderError)
	claims["exp"] = 881
	claims["azp"] = "another"
	sign()
	check(ProviderError)
	opt.AllowCrossClientIdentity = true
	provider, err = NewOIDCProvider(opt)
	if err != nil {
		t.Fatal(err)
	}
	flow, err = NewFlow(Options{Provider: provider, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := flow.Finish(t.Context(), q, start.Transient); err != nil {
		t.Fatal("cross-client authorized party", err)
	}
	claims["aud"] = "another"
	sign()
	check(ProviderError)
	g, err := NewGoogleProvider(GoogleOptions{ClientID: "client", Clock: clock})
	if err != nil || g.Info().ID != "google" || !g.Info().UsesNonce {
		t.Fatal("Google defaults", err)
	}
}

func TestOIDCRefusesANegativeClockTolerance(t *testing.T) {
	_, err := NewOIDCProvider(OIDCOptions{Issuer: "https://idp.example", ClientID: "rp", ClockTolerance: -time.Second})
	var failure *Error
	if !errors.As(err, &failure) || failure.Code != Configuration {
		t.Fatal("negative clock tolerance accepted", err)
	}
}
