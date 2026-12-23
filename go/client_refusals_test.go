package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func fixedClient(t *testing.T, authorize string, clock oauth2.Clock) *oauth2.DirectClient {
	t.Helper()
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: "https://issuer.example", ClientID: "app", Clock: clock,
		AuthorizationEndpoint: authorize, TokenEndpoint: "https://issuer.example/token", RevocationEndpoint: "https://issuer.example/revoke",
		IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuthorizeRefusesUnsafeRequests(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	openid, _ := oauth2.ParseScope("openid")
	read, _ := oauth2.ParseScope("read")
	c := fixedClient(t, "https://issuer.example/authorize", clock)
	for name, o := range map[string]oauth2.LoginOptions{
		"reserved extra":         {RedirectURI: "https://app.example/cb", Extra: map[string]string{"code_challenge": "x"}},
		"http redirect":          {RedirectURI: "http://app.example/cb"},
		"redirect with a code":   {RedirectURI: "https://app.example/cb?code=1"},
		"redirect with an error": {RedirectURI: "https://app.example/cb?error_uri=x"},
		"max_age without openid": {RedirectURI: "https://app.example/cb", Scope: read, MaxAge: oauth2.MaxAgeSeconds(60)},
		"max_age beyond 2^53":    {RedirectURI: "https://app.example/cb", Scope: openid, MaxAge: oauth2.MaxAgeSeconds(1 << 53)},
		"origin with a path":     {RedirectURI: "https://app.example/cb", Origin: "https://login.example/x"},
	} {
		if _, err := c.AuthorizeWithOptions(t.Context(), o); err == nil {
			t.Error(name, "accepted")
		}
	}
	for name, endpoint := range map[string]string{
		"endpoint max_age not a number": "https://issuer.example/authorize?max_age=soon",
		"endpoint max_age repeated":     "https://issuer.example/authorize?max_age=1&max_age=2",
	} {
		if _, err := fixedClient(t, endpoint, clock).AuthorizeWithOptions(t.Context(), oauth2.LoginOptions{RedirectURI: "https://app.example/cb", Scope: openid}); err == nil {
			t.Error(name, "accepted")
		}
	}
	r, err := fixedClient(t, "https://issuer.example/authorize?max_age=30&MAX_AGE=9&prompt=login&state=stale", clock).AuthorizeWithOptions(t.Context(), oauth2.LoginOptions{RedirectURI: "https://app.example/cb", Scope: openid})
	if err != nil {
		t.Fatal(err)
	}
	q, _ := url.Parse(r.URL)
	if v := q.Query(); v.Get("max_age") != "30" || v.Has("MAX_AGE") || v.Get("prompt") != "login" || v.Get("state") != r.State {
		t.Fatal("endpoint parameters", r.URL)
	}
	r, err = fixedClient(t, "https://issuer.example/authorize?max_age=30", clock).AuthorizeWithOptions(t.Context(), oauth2.LoginOptions{RedirectURI: "https://app.example/cb", Scope: openid, MaxAge: oauth2.NoMaxAgeRequested()})
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := url.Parse(r.URL); q.Query().Has("max_age") || q.Query().Has("scope") == false {
		t.Fatal("explicit no max_age kept the endpoint's", r.URL)
	}
}

func TestCallbackRefusesMalformedResponses(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	c := fixedClient(t, "https://issuer.example/authorize", clock)
	start := func() *oauth2.AuthorizationRequest {
		r, err := c.AuthorizeWithOptions(t.Context(), oauth2.LoginOptions{RedirectURI: "https://app.example/cb?tenant=a"})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	var none *oauth2.AuthorizationRequest
	if _, err := none.CallbackResult(t.Context(), "https://app.example/cb"); !errors.Is(err, oauth2.ErrInvalidCallback) {
		t.Error("nil request", err)
	}
	if _, err := (&oauth2.AuthorizationRequest{}).Callback(t.Context(), "https://app.example/cb"); !errors.Is(err, oauth2.ErrInvalidCallback) {
		t.Error("request without pending state", err)
	}
	for name, raw := range map[string]func(state string) string{
		"other host": func(s string) string {
			return "https://evil.example/cb?tenant=a&code=c&iss=https%3A%2F%2Fissuer.example&state=" + s
		},
		"fragment":  func(s string) string { return "https://app.example/cb?tenant=a&code=c&state=" + s + "#x" },
		"user info": func(s string) string { return "https://u@app.example/cb?tenant=a&code=c&state=" + s },
		"lost fixed query": func(s string) string {
			return "https://app.example/cb?code=c&iss=https%3A%2F%2Fissuer.example&state=" + s
		},
		"bad query escape": func(s string) string { return "https://app.example/cb?tenant=a&code=%zz&state=" + s },
		"repeated code":    func(s string) string { return "https://app.example/cb?tenant=a&code=c&code=d&state=" + s },
		"wrong state": func(string) string {
			return "https://app.example/cb?tenant=a&code=c&iss=https%3A%2F%2Fissuer.example&state=other"
		},
		"missing issuer": func(s string) string { return "https://app.example/cb?tenant=a&code=c&state=" + s },
		"code and error": func(s string) string {
			return "https://app.example/cb?tenant=a&code=c&error=access_denied&iss=https%3A%2F%2Fissuer.example&state=" + s
		},
		"unknown error": func(s string) string {
			return "https://app.example/cb?tenant=a&error=made_up&iss=https%3A%2F%2Fissuer.example&state=" + s
		},
		"no code": func(s string) string {
			return "https://app.example/cb?tenant=a&iss=https%3A%2F%2Fissuer.example&state=" + s
		},
		"unparsable callback": func(s string) string { return "https://app.example:bad/cb?state=" + s },
	} {
		r := start()
		if _, err := r.CallbackResult(t.Context(), raw(r.State)); !errors.Is(err, oauth2.ErrInvalidCallback) {
			t.Error(name, err)
		}
	}
	r := start()
	_, err := r.CallbackResult(t.Context(), "https://app.example/cb?tenant=a&error=access_denied&error_description=no&iss=https%3A%2F%2Fissuer.example&state="+r.State)
	var upstream *oauth2.Error
	if !errors.As(err, &upstream) || upstream.Code() != "access_denied" || !upstream.IsUpstream() {
		t.Fatal("known refusal", err)
	}
	if _, err := r.CallbackResult(t.Context(), "https://app.example/cb?tenant=a&error=access_denied&iss=https%3A%2F%2Fissuer.example&state="+r.State); !errors.Is(err, oauth2.ErrInvalidCallback) {
		t.Error("request reused", err)
	}
	r = start()
	now = now.Add(time.Hour)
	if _, err := r.CallbackResult(t.Context(), "https://app.example/cb?tenant=a&code=c&iss=https%3A%2F%2Fissuer.example&state="+r.State); !errors.Is(err, oauth2.ErrInvalidCallback) {
		t.Error("expired request", err)
	}
}

func TestClientCallsRefuseMissingCredentialsBeforeTheNetwork(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	c := fixedClient(t, "https://issuer.example/authorize", clock)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req, _ := http.NewRequest("GET", "https://api.example/x", nil)
	live := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), TokenType: "Bearer"}
	expired := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), TokenType: "Bearer", ExpiresAt: new(clock().Add(-time.Second))}
	two := func(_ any, err error) error { return err }
	for name, err := range map[string]error{
		"code exchange without code":      two(c.ExchangeAuthorizationCodeResult(t.Context(), "", "https://app.example/cb", oauth2.NewVerifier())),
		"code exchange with bad verifier": two(c.ExchangeAuthorizationCode(t.Context(), "c", "https://app.example/cb", "short")),
		"code exchange over http":         two(c.ExchangeAuthorizationCode(t.Context(), "c", "http://app.example/cb", oauth2.NewVerifier())),
		"refresh without token":           two(c.RefreshWithOptions(t.Context(), "", oauth2.RefreshExchangeOptions{})),
		"revoke without token":            c.Revoke(t.Context(), "", "access_token"),
		"DPoP token as bearer":            two(c.DoBearer(t.Context(), req, "https://api.example", &oauth2.ClientToken{AccessToken: oauth2.MustSecret("a"), TokenType: "DPoP"})),
		"nil bearer":                      two(c.DoBearer(t.Context(), req, "https://api.example", nil)),
		"cancelled resource request":      two(c.AuthorizeResourceRequest(ctx, req, "https://api.example", live)),
		"nil resource request":            two(c.AuthorizeResourceRequest(t.Context(), nil, "https://api.example", live)),
		"expired resource credential":     two(c.AuthorizeResourceRequest(t.Context(), req, "https://api.example", expired)),
		"http resource origin":            two(c.AuthorizeResourceRequest(t.Context(), req, "http://api.example", live)),
		"request for another origin":      two(c.AuthorizeResourceRequest(t.Context(), req, "https://other.example", live)),
	} {
		if err == nil {
			t.Error(name, "accepted")
		}
	}
	bare := &http.Request{Method: "GET", URL: req.URL}
	out, err := c.AuthorizeResourceRequest(t.Context(), bare, "https://api.example", live)
	if err != nil || out.Header.Get("Authorization") != "Bearer a" || bare.Header != nil {
		t.Fatal("headerless request", err)
	}
}
