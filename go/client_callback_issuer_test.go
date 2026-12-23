package oauth2_test

import (
	"errors"
	"github.com/udibo/oauth2/go"
	"net/url"
	"testing"
	"time"
)

func TestLoginOptionsPinIssuerAndOwnedParameters(t *testing.T) {
	ctx := t.Context()
	const issuer = "https://issuer.example/tenant"
	const origin = "https://preview.example"
	const redirect = "https://app.example/cb"
	clock := func() time.Time { return time.Unix(1000, 0) }
	opts := oauth2.DirectClientOptions{Issuer: issuer, AuthorizationEndpoint: "https://issuer.example/path?STATE=old&Request=spoof&bad.name=bad&brand=a&brand=b", AuthorizationParams: map[string]string{"prompt": "login", "ui_locales": "en"}, IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks"}, ClientID: "app", Clock: clock}
	c, e := oauth2.NewDirectClient(opts)
	if e != nil {
		t.Fatal(e)
	}
	opts.AuthorizationParams["ui_locales"] = "changed"
	scope, _ := oauth2.NewScope("openid")
	p, e := c.AuthorizeWithOptions(ctx, oauth2.LoginOptions{RedirectURI: redirect, Origin: origin, Scope: scope, Extra: map[string]string{"prompt": "consent", "max_age": "30"}})
	if e != nil {
		t.Fatal(e)
	}
	u, _ := url.Parse(p.URL)
	q := u.Query()
	if u.Host != "preview.example" || u.Path != "/path" || q.Has("STATE") || q.Has("Request") || q.Get("bad.name") != "bad" || len(q["brand"]) != 2 || q.Get("state") != p.State || !oauth2.ValidVerifier(p.State) || q.Get("prompt") != "consent" || q.Get("ui_locales") != "en" || q.Get("max_age") != "30" || q.Get("redirect_uri") != redirect {
		t.Fatal(q)
	}
	for _, name := range []string{"State", "CLIENT_ID", "Redirect.URI", "max_AGE", " request", "request_URI", "Nonce", ""} {
		if _, e = c.AuthorizeWithParams(ctx, redirect, scope, map[string]string{name: "x"}); e == nil {
			t.Fatal("accepted", name)
		}
	}
	for _, values := range [][]string{nil, {""}, {origin + "/wrong"}, {origin + "/tenant", issuer}} {
		if e := c.VerifyAuthorizationResponseIssuer(ctx, url.Values{"iss": values}, origin); !errors.Is(e, oauth2.ErrInvalidCallback) {
			t.Fatal(values, e)
		}
	}
	for _, v := range []string{issuer, origin + "/tenant"} {
		if e = c.VerifyAuthorizationResponseIssuer(ctx, url.Values{"iss": {v}}, origin); e != nil {
			t.Fatal(e)
		}
	}
	if e = c.VerifyAuthorizationResponseIssuer(ctx, url.Values{"iss": {origin + "/tenant"}}, ""); !errors.Is(e, oauth2.ErrInvalidCallback) {
		t.Fatal(e)
	}
	if _, e = c.AuthorizeWithOptions(ctx, oauth2.LoginOptions{RedirectURI: redirect, Origin: origin + "/path"}); e == nil {
		t.Fatal("accepted origin with a path")
	}
	store, _ := oauth2.NewMemoryAuthRequestStorage(clock, 20)
	target, e := c.AuthorizeStoredWithOptions(ctx, store, "bound", redirect, oauth2.StoredAuthorizationOptions{Origin: origin, Scope: scope})
	if e != nil {
		t.Fatal(e)
	}
	a, _ := url.Parse(target)
	result := url.Values{"iss": {origin + "/tenant"}, "state": {a.Query().Get("state")}, "error": {"access_denied"}}
	_, e = c.CallbackStored(ctx, store, "bound", redirect, redirect+"?"+result.Encode())
	var refusal *oauth2.Error
	if !errors.As(e, &refusal) || refusal.Code() != "access_denied" {
		t.Fatal(e)
	}
}
