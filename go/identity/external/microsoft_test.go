package external

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/internal/microsoft"
)

func TestMicrosoftDiscoveryIsolation(t *testing.T) {
	const doc = `{"issuer":"https://login.microsoftonline.com/{tenantid}/v2.0","authorization_endpoint":"https://login.microsoftonline.com/a","token_endpoint":"https://login.microsoftonline.com/t","jwks_uri":"https://login.microsoftonline.com/k"}`
	var calls atomic.Int32
	transport := transportFunc(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(doc)), Header: http.Header{"Content-Type": {"application/json"}}}, nil
	})
	cache := oauth2.NewMemoryDiscoveryCache(time.Now, time.Hour, 4)
	opts := MicrosoftOptions{ClientID: "client", ClientSecret: oauth2.MustSecret("secret"), Audience: "common", Clock: time.Now, Transport: transport, DiscoveryCache: cache}
	input := AuthorizationInput{State: "state", Nonce: "nonce", RedirectURI: "https://app.test/callback", CodeChallenge: "challenge"}
	for range 2 {
		p, err := NewMicrosoftProvider(opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = p.AuthorizationURL(t.Context(), input); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("Microsoft did not reuse the cached discovery document")
	}
	issuer := microsoft.Issuer("common")
	for _, shared := range []oauth2.DiscoveryCache{cache, nil} {
		before := calls.Load()
		generic, err := NewOIDCProvider(OIDCOptions{ClientID: "client", Clock: time.Now, Issuer: issuer, Transport: transport, DiscoveryCache: shared})
		if err != nil {
			t.Fatal(err)
		}
		_, err = generic.AuthorizationURL(t.Context(), input)
		var refused *Error
		if !errors.As(err, &refused) || refused.Code != Configuration || calls.Load() == before {
			t.Fatalf("generic discovery must fetch and refuse the template: %v", err)
		}
	}
	poisoned := oauth2.NewMemoryDiscoveryCache(time.Now, time.Hour, 4)
	_, err := poisoned.Resolve(t.Context(), issuer+"#microsoft", func(context.Context) (json.RawMessage, error) {
		return json.RawMessage(strings.Replace(doc, microsoft.Template, "https://evil.example", 1)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	opts.DiscoveryCache = poisoned
	p, err := NewMicrosoftProvider(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.AuthorizationURL(t.Context(), input); err == nil {
		t.Fatal("trusted a poisoned discovery cache")
	}
}

// Direct calls can bypass the bindings that ExternalAuthFlow normally supplies.
func TestMicrosoftDirectCallsRequireBrowserBindings(t *testing.T) {
	var requests atomic.Int32
	opts := MicrosoftOptions{Audience: "common", ClientID: "client", ClientSecret: oauth2.MustSecret("secret"), Clock: time.Now, Scopes: []string{"openid"}, Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		requests.Add(1)
		if r.Method != http.MethodGet {
			t.Error("redeemed an unbound code")
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"issuer":"https://login.microsoftonline.com/{tenantid}/v2.0","authorization_endpoint":"https://login.microsoftonline.com/a","token_endpoint":"https://login.microsoftonline.com/t","jwks_uri":"https://login.microsoftonline.com/k"}`))}, nil
	})}
	p, err := NewMicrosoftProvider(opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.Scopes[0] = "changed"
	if p.Info().DefaultScopes[0] != "openid" {
		t.Fatal("caller could mutate the configured scopes")
	}
	if _, err = p.AuthorizationURL(t.Context(), AuthorizationInput{RedirectURI: "https://app.test/callback", State: "state", Nonce: "nonce"}); err == nil || requests.Load() != 0 {
		t.Fatal("started without a PKCE challenge")
	}
	if _, err = p.FetchProfile(t.Context(), ProfileInput{RedirectURI: "https://app.test/callback", Code: oauth2.MustSecret("one"), Nonce: "nonce"}); err == nil || requests.Load() != 1 {
		t.Fatal("accepted a missing verifier")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = p.FetchProfile(ctx, ProfileInput{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation on a cache hit: %v", err)
	}
}
