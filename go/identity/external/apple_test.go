package external

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestAppleSignIn(t *testing.T) {
	first, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	var tokenCalls, keyCalls atomic.Int32
	var keysDown atomic.Bool
	var compact string
	var active atomic.Pointer[jose.JSONWebKey]
	active.Store(&jose.JSONWebKey{Key: first.Public(), KeyID: "one", Algorithm: "RS256", Use: "sig"})
	const callback = "https://app.example/cb"
	transport := transportFunc(func(r *http.Request) (*http.Response, error) {
		var response any
		switch r.URL.String() {
		case AppleAudience + "/auth/token":
			tokenCalls.Add(1)
			if r.Method != "POST" || r.PostFormValue("client_secret") != "assertion" || r.PostFormValue("redirect_uri") != callback || r.PostFormValue("code") != "code" || r.PostFormValue("client_id") != "web" || r.PostForm.Has("code_verifier") {
				t.Error("token exchange parameters")
			}
			response = map[string]string{"id_token": compact}
		case AppleAudience + "/auth/keys":
			keyCalls.Add(1)
			if r.Method != "GET" || r.Header.Get("Authorization") != "" {
				t.Error("JWKS request")
			}
			if keysDown.Load() {
				return &http.Response{StatusCode: 503, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}, nil
			}
			response = jose.JSONWebKeySet{Keys: []jose.JSONWebKey{*active.Load()}}
		default:
			return nil, fmt.Errorf("unexpected provider endpoint %s", r.URL)
		}
		raw, err := json.Marshal(response)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	clock := func() time.Time { return now }
	provider, err := NewAppleProvider(AppleOptions{AppleClientSecretOptions: AppleClientSecretOptions{Clock: clock, ClientID: "web"}, ClientSecret: func(context.Context) (string, error) { return "assertion", nil }, Transport: transport})
	if err != nil {
		t.Fatal(err)
	}
	flow, err := NewFlow(Options{Clock: clock, Provider: provider})
	if err != nil {
		t.Fatal(err)
	}
	start, err := flow.Start(t.Context(), StartOptions{RedirectURI: callback})
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme+"://"+u.Host+u.Path != AppleAudience+"/auth/authorize" || q.Get("response_mode") != "form_post" || q.Get("scope") != "name email" || q.Get("nonce") != start.Transient.Nonce || start.Transient.CodeVerifier.Expose() != "" || q.Has("code_challenge") {
		t.Fatal("Apple authorization parameters")
	}
	callbackForm := url.Values{"state": {start.Transient.State}, "code": {"code"}}
	claims := map[string]any{"iss": AppleAudience, "sub": "stable", "email": "alias@privaterelay.appleid.com", "email_verified": "true", "is_private_email": "true", "iat": 999, "exp": 1005, "aud": []string{"another", "web"}, "azp": "web", "nonce": start.Transient.Nonce}
	sign := func(key *rsa.PrivateKey, kid string) {
		t.Helper()
		opts := new(jose.SignerOptions)
		if kid != "" {
			opts.WithHeader("kid", kid)
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		compact, err = sig.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
	}
	reject := func(want ErrorCode) {
		t.Helper()
		profile, err := flow.Finish(t.Context(), callbackForm, start.Transient)
		var e *Error
		if profile != nil || !errors.As(err, &e) || e.Code != want {
			t.Fatalf("got %v %v, want %s", profile, err, want)
		}
	}
	accept := func() {
		t.Helper()
		profile, err := flow.Finish(t.Context(), callbackForm, start.Transient)
		if err != nil || profile.Subject != "stable" || profile.Email != "alias@privaterelay.appleid.com" || !profile.EmailVerified || stringField(profile.Raw, "is_private_email") != "true" {
			t.Fatalf("got %v %v", profile, err)
		}
	}
	callbackForm.Set("iss", "https://elsewhere.example")
	reject(InvalidCallback)
	if tokenCalls.Load() != 0 {
		t.Fatal("redeemed before checking callback issuer")
	}
	callbackForm.Del("iss")
	sign(first, "one")
	accept()
	accept()
	if keyCalls.Load() != 1 {
		t.Fatal("did not cache Apple keys")
	}
	sign(first, "")
	reject(ProviderError)
	sign(second, "one")
	reject(ProviderError)
	if keyCalls.Load() != 1 {
		t.Fatal("refetched after invalid signature or absent kid")
	}
	active.Store(&jose.JSONWebKey{Key: second.Public(), KeyID: "two", Algorithm: "RS256", Use: "sig"})
	claims["email_verified"] = true
	sign(second, "two")
	reject(ProviderError)
	if keyCalls.Load() != 1 {
		t.Fatal("an unknown kid refetched keys loaded moments ago")
	}
	later := func(seconds int64) {
		now = now.Add(time.Duration(seconds) * time.Second)
		claims["iat"], claims["exp"] = now.Unix()-1, now.Unix()+5
	}
	later(31)
	sign(second, "two")
	accept()
	if keyCalls.Load() != 2 {
		t.Fatal("did not refresh keys for a new kid")
	}
	sign(second, "unpublished")
	reject(ProviderError)
	if keyCalls.Load() != 2 {
		t.Fatal("unknown kid refetched within the interval", keyCalls.Load())
	}
	later(31)
	sign(second, "unpublished")
	reject(ProviderError)
	if keyCalls.Load() != 3 {
		t.Fatal("unknown kid refresh count", keyCalls.Load())
	}
	keysDown.Store(true)
	later(31)
	sign(second, "unpublished")
	reject(ProviderError)
	reject(ProviderError)
	if keyCalls.Load() != 4 {
		t.Fatal("a failed refetch was retried for each token", keyCalls.Load())
	}
	sign(second, "two")
	accept()
	keysDown.Store(false)
	claims["nonce"] = "different"
	sign(second, "two")
	reject(NonceMismatch)
	claims["nonce"] = start.Transient.Nonce
	claims["azp"] = "different"
	sign(second, "two")
	reject(ProviderError)
	claims["azp"] = "web"
	sign(second, "two")
	later(124)
	accept()
	later(1)
	reject(ProviderError)
}
