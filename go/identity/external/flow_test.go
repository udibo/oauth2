package external

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type testProvider struct {
	authorization AuthorizationInput
	exchange      ProfileInput
	calls         int
	profile       *Profile
}

func (*testProvider) Info() ProviderInfo {
	return ProviderInfo{ID: "test", UsesPKCE: true, UsesNonce: true, DefaultScopes: []string{"openid"}}
}
func (p *testProvider) AuthorizationURL(_ context.Context, in AuthorizationInput) (string, error) {
	p.authorization = in
	return "https://provider.example/authorize", nil
}
func (p *testProvider) FetchProfile(_ context.Context, in ProfileInput) (*Profile, error) {
	p.exchange = in
	p.calls++
	return p.profile, nil
}

func TestFlowCallback(t *testing.T) {
	now := time.Unix(9000, 0)
	p := &testProvider{profile: &Profile{Provider: "test", Subject: "123"}}
	flow, err := NewFlow(Options{Provider: p, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	start := func() *StartResult {
		t.Helper()
		out, err := flow.Start(t.Context(), StartOptions{RedirectURI: "https://app.example/cb", Prompt: "login"})
		if err != nil {
			t.Fatal(err)
		}
		if p.authorization.State != out.Transient.State || !slices.Equal(p.authorization.Scopes, []string{"openid"}) ||
			p.authorization.Nonce != out.Transient.Nonce || p.authorization.Prompt != "login" ||
			p.authorization.CodeChallenge != oauth2.S256Challenge(out.Transient.CodeVerifier.Expose()) || !oauth2.ValidVerifier(out.Transient.CodeVerifier.Expose()) {
			t.Fatal("incorrect authorization binding")
		}
		return out
	}
	one, two := start(), start()
	if one.Transient.State == two.Transient.State || one.Transient.CodeVerifier.Equal(two.Transient.CodeVerifier) || one.Transient.Nonce == two.Transient.Nonce {
		t.Fatal("repeated transient secrets")
	}
	raw, err := json.Marshal(one.Transient.Stored())
	if err != nil {
		t.Fatal(err)
	}
	var stored StoredTransient
	if err = json.Unmarshal(raw, &stored); err != nil || stored != one.Transient.Stored() {
		t.Fatal("transient round trip", err)
	}
	tr, err := stored.Restore()
	if err != nil || !tr.CodeVerifier.Equal(one.Transient.CodeVerifier) {
		t.Fatal("transient restore", err)
	}
	if leaked, _ := json.Marshal(one.Transient); strings.Contains(string(leaked), one.Transient.CodeVerifier.Expose()) {
		t.Fatal("transient JSON carried the verifier")
	}
	q := url.Values{"state": {tr.State}, "code": {"code"}, "iss": {"https://provider.example"}}
	got, err := flow.Finish(t.Context(), q, tr)
	if err != nil || got.Subject != "123" || p.exchange.Issuer == nil || *p.exchange.Issuer != q.Get("iss") || p.exchange.Nonce != tr.Nonce || p.exchange.CodeVerifier != tr.CodeVerifier.Expose() || p.exchange.RedirectURI != tr.RedirectURI {
		t.Fatal("exchange", err)
	}
	for _, tc := range []struct {
		name   string
		code   ErrorCode
		change func(url.Values, *Transient)
	}{
		{"wrong provider", Configuration, func(_ url.Values, r *Transient) { r.Provider = "other" }},
		{"future", TransientExpired, func(_ url.Values, r *Transient) { r.CreatedAt = r.CreatedAt.Add(time.Millisecond) }},
		{"expiry equality", TransientExpired, func(_ url.Values, r *Transient) { r.CreatedAt = r.CreatedAt.Add(-DefaultMaxTransientAge) }},
		{"expiry within millisecond", TransientExpired, func(_ url.Values, r *Transient) {
			r.CreatedAt = r.CreatedAt.Add(-DefaultMaxTransientAge + 900*time.Microsecond)
		}},
		{"missing state", InvalidCallback, func(q url.Values, _ *Transient) { q.Del("state") }},
		{"wrong state takes precedence over provider error", StateMismatch, func(q url.Values, _ *Transient) { q.Set("state", "wrong"); q.Set("error", "denied") }},
		{"provider decline", ProviderError, func(q url.Values, _ *Transient) { q.Set("error", "denied"); q.Set("error_description", "secret data") }},
		{"missing code", InvalidCallback, func(q url.Values, _ *Transient) { q.Del("code") }},
		{"multiple state", InvalidCallback, func(q url.Values, r *Transient) { q.Add("state", r.State) }},
		{"multiple code", InvalidCallback, func(q url.Values, _ *Transient) { q.Add("code", "other") }},
		{"multiple issuer", InvalidCallback, func(q url.Values, _ *Transient) { q.Add("iss", "other") }},
		{"empty issuer", InvalidCallback, func(q url.Values, _ *Transient) { q.Set("iss", "") }},
		{"missing verifier", InvalidCallback, func(_ url.Values, r *Transient) { r.CodeVerifier = oauth2.MustSecret("") }},
		{"missing nonce", InvalidCallback, func(_ url.Values, r *Transient) { r.Nonce = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := tr
			params, err := url.ParseQuery(q.Encode())
			if err != nil {
				t.Fatal(err)
			}
			tc.change(params, &row)
			_, err = flow.Finish(t.Context(), params, row)
			var failure *Error
			if !errors.As(err, &failure) || failure.Code != tc.code || p.calls != 1 || strings.Contains(err.Error(), "secret data") {
				t.Fatalf("unexpected callback outcome %v, calls %d", err, p.calls)
			}
		})
	}
	p.profile = &Profile{Provider: "other", Subject: "123"}
	if _, err := flow.Finish(t.Context(), q, tr); err == nil {
		t.Fatal("accepted profile from a different provider")
	}
}

func TestProviderURL(t *testing.T) {
	for _, raw := range []string{
		"https://idp.example/token",
		"https://idp.example:8443/token?x=1",
		"http://localhost/token",
		"http://localhost:8080/token",
		"http://LocalHost:8080/token",
		"http://127.0.0.1:9000",
		"http://[::1]:9000/token",
		"http://[::1]",
	} {
		if !providerURL(raw) {
			t.Errorf("refused %q", raw)
		}
	}
	for _, raw := range []string{
		"http://idp.example/token",
		"http://localhost.idp.example/token",
		"http://127.0.0.2/token",
		"http://127.1/token",
		"http://0x7f000001/token",
		"http://[0:0:0:0:0:0:0:1]/token",
		"http://localhost:8080@idp.example/token",
		"https://user@idp.example/token",
		"https://idp.example/token#fragment",
		"https://idp.example\\token",
		"ftp://idp.example/token",
		"http:localhost/token",
		"/token",
		"",
	} {
		if providerURL(raw) {
			t.Errorf("allowed %q", raw)
		}
	}
}

func TestFlowCallbackURIMayBeLoopbackHTTP(t *testing.T) {
	flow, err := NewFlow(Options{Provider: &testProvider{}, Clock: func() time.Time { return time.Unix(9000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	for _, redirect := range []string{"https://app.example/callback", "http://localhost:3000/callback", "http://127.0.0.1:3000/callback", "http://[::1]:3000/callback"} {
		if _, err := flow.Start(context.Background(), StartOptions{RedirectURI: redirect}); err != nil {
			t.Errorf("refused %q: %v", redirect, err)
		}
	}
	for _, redirect := range []string{"http://app.example/callback", "http://localhost.app.example/callback", "https://app.example/callback#done", "https://user@app.example/callback"} {
		var refusal *Error
		if _, err := flow.Start(context.Background(), StartOptions{RedirectURI: redirect}); !errors.As(err, &refusal) || refusal.Code != Configuration {
			t.Errorf("allowed %q: %v", redirect, err)
		}
	}
}
