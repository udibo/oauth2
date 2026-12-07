package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

type budgetClients struct {
	authRegistry
	reg oauth2.RegisteredClient
}

func (b *budgetClients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if id != b.reg.Client.ClientID() {
		return nil, nil
	}
	return &b.reg, nil
}

func TestTokenSizeLimits(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(jose.JSONWebKey{Key: key, KeyID: "key", Algorithm: "ES256"})
	if err != nil {
		t.Fatal(err)
	}
	store, sub, clock := memoryFixture(t)
	sub.Client = registeredClient("app")
	sub.Scope, err = oauth2.NewScope("openid")
	if err != nil {
		t.Fatal(err)
	}
	reg := oauth2.RegisteredClient{Client: sub.Client, Public: true, GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType}, AccessTokenFormat: "jwt"}
	const issuer = "https://issuer.example"
	check := oauth2.TokenSizeOptions{Issuer: issuer, SigningKeys: keys, Clock: clock}
	sizes, err := oauth2.CheckClientTokenSizes(reg, check)
	if err != nil || sizes.IDToken == nil || sizes.AccessToken == nil || sizes.AccessToken.Algorithm != "ES256" {
		t.Fatal(sizes, err)
	}
	check.Budgets = oauth2.TokenBudgets{IDTokenBytes: sizes.IDToken.Bytes, AccessTokenBytes: sizes.AccessToken.Bytes}
	if _, err := oauth2.CheckClientTokenSizes(reg, check); err != nil {
		t.Fatal("inclusive budget", err)
	}
	check.Budgets.AccessTokenBytes--
	var oversize *oauth2.TokenSizeError
	if _, err := oauth2.CheckClientTokenSizes(reg, check); !errors.As(err, &oversize) || oversize.Bytes != sizes.AccessToken.Bytes {
		t.Fatal("expected measured size", err)
	}
	check.SkipIDToken = true
	reg.AccessTokenFormat = "opaque"
	opaque, err := oauth2.CheckClientTokenSizes(reg, check)
	if err != nil || opaque.IDToken != nil || opaque.AccessToken != nil {
		t.Fatal(opaque, err)
	}
	reg.AccessTokenFormat = "jwt"

	verifier := oauth2.NewVerifier()
	code := oauth2.AuthorizationCode{Code: oauth2.MustSecret("one"), GrantSubject: sub, ChallengeMethod: "S256", Challenge: oauth2.S256Challenge(verifier), Nonce: "nonce", RedirectURI: "https://app.example/cb", ExpiresAt: clock().Add(time.Minute)}
	if err := store.SaveAuthorizationCode(t.Context(), code); err != nil {
		t.Fatal(err)
	}
	exchange := func(b oauth2.TokenBudgets) *httptest.ResponseRecorder {
		t.Helper()
		server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: issuer, SigningKeys: keys, TokenBudgets: b,
			Services: oauth2.ServerServices{Clock: clock, Clients: &budgetClients{reg: reg}, Tokens: store, AuthorizationCodes: store},
			AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
				t.Fatal("unexpected authorization")
				return oauth2.AuthorizationApproval{}, nil
			}}})
		if err != nil {
			t.Fatal(err)
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code.Code.Expose()}, "client_id": {"app"}, "code_verifier": {verifier}, "redirect_uri": {code.RedirectURI}}
		r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	for _, budget := range []oauth2.TokenBudgets{{IDTokenBytes: 1}, {AccessTokenBytes: 1}} {
		w := exchange(budget)
		if w.Code != 500 || strings.Contains(w.Body.String(), "nonce") || strings.Contains(w.Body.String(), "bytes") {
			t.Fatalf("invalid size refusal %d %s", w.Code, w.Body)
		}
		saved, err := store.GetAuthorizationCode(t.Context(), code.Code.Expose())
		if err != nil || saved == nil {
			t.Fatal("size refusal consumed the code", err)
		}
	}
	w := exchange(oauth2.TokenBudgets{})
	// expires_in is numeric, so read only the credential fields here.
	var tokens struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &tokens); err != nil || w.Code != 200 || tokens.Access == "" || tokens.ID == "" {
		t.Fatalf("retry %d %s %v", w.Code, w.Body, err)
	}
}
