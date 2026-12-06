package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestSigningProviderRotation(t *testing.T) {
	current, e := oauth2.GenerateSigningKey("ES256")
	if e != nil {
		t.Fatal(e)
	}
	next, e := oauth2.GenerateSigningKey("ES256")
	if e != nil {
		t.Fatal(e)
	}
	first, e := oauth2.NewSigningKeys(current)
	if e != nil {
		t.Fatal(e)
	}
	second, e := oauth2.NewRotatingSigningKeys([]jose.JSONWebKey{next}, []jose.JSONWebKey{current.Public()})
	if e != nil {
		t.Fatal(e)
	}
	snapshot := first
	provider := oauth2.SigningKeyProvider(func(context.Context) (*oauth2.SigningKeys, error) {
		if snapshot == nil {
			return nil, errors.New("offline")
		}
		return snapshot, nil
	})
	clock := func() time.Time { return time.Unix(1000, 0) }
	const issuer = "https://issuer.example"
	builds := 0
	resolver, e := oauth2.NewKeyedAuthorizationServer(provider, func(k *oauth2.SigningKeys) (*oauth2.AuthorizationServer, error) {
		builds++
		f, err := oauthtest.NewServer(t.Context(), oauthtest.ServerOptions{Issuer: issuer, Clock: clock, SigningKeys: k})
		if err != nil {
			return nil, err
		}
		return f.AuthorizationServer, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	generator, e := oauth2.NewJWTTokenGenerator(oauth2.JWTTokenGeneratorOptions{Issuer: issuer, Clock: clock, KeyProvider: provider})
	if e != nil {
		t.Fatal(e)
	}
	issue := func() (string, error) {
		return generator.GenerateAccessToken(t.Context(), oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: registeredClient("service")}})
	}
	check := func(want jose.JSONWebKey, wantKids []string) {
		t.Helper()
		tok, err := issue()
		if err != nil {
			t.Fatal(err)
		}
		signed, err := jose.ParseSignedCompact(tok, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = signed.Verify(want.Public()); err != nil || signed.Signatures[0].Protected.KeyID != want.KeyID {
			t.Fatal("token did not use current key", err)
		}
		r := httptest.NewRequest(http.MethodGet, issuer+"/.well-known/jwks.json", nil)
		server, err := resolver(t.Context(), r)
		if err != nil {
			t.Fatal(err)
		}
		r = httptest.NewRequest(http.MethodGet, server.EndpointURL(oauth2.EndpointJWKS), nil)
		w := httptest.NewRecorder()
		resolver.ServeHTTP(w, r)
		var jwks jose.JSONWebKeySet
		if err = json.Unmarshal(w.Body.Bytes(), &jwks); err != nil || w.Code != 200 {
			t.Fatal(w.Code, err)
		}
		ids := []string{}
		for _, k := range jwks.Keys {
			if !k.IsPublic() {
				t.Fatal("private key published")
			}
			ids = append(ids, k.KeyID)
		}
		if !slices.Equal(ids, wantKids) {
			t.Fatal(ids)
		}
	}
	check(current, []string{current.KeyID})
	snapshot = second
	check(next, []string{next.KeyID, current.KeyID})
	if builds != 2 {
		t.Fatal("rebuilt unchanged key snapshot", builds)
	}
	snapshot = nil
	if tok, e := issue(); e == nil || tok != "" {
		t.Fatal("provider failure issued a token")
	}
	w := httptest.NewRecorder()
	resolver.ServeHTTP(w, httptest.NewRequest("GET", issuer+"/.well-known/oauth-authorization-server", nil))
	if w.Code != 500 || strings.Contains(w.Body.String(), "offline") {
		t.Fatal(w.Code, w.Body.String())
	}
	if oauth2.PublicSuffixListInfo() == "" {
		t.Fatal("missing PSL revision")
	}
}
