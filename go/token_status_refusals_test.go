package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type statusClients struct{}

func (statusClients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if id != "app" && id != "other" {
		return nil, nil
	}
	return &oauth2.RegisteredClient{Client: registeredClient(id), GrantTypes: []oauth2.GrantType{"client_credentials"}}, nil
}
func (statusClients) VerifyClientSecret(_ context.Context, _ oauth2.Client, secret string) (bool, error) {
	return secret == "secret", nil
}

func TestTokenStatusEndpointsRefuseAndHideTokens(t *testing.T) {
	store, sub, now := memoryFixture(t)
	live, expired := now().Add(time.Hour), now().Add(-time.Second)
	for _, tok := range []oauth2.Token{
		{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &live}, AccessToken: oauth2.MustSecret("access"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("refresh"), FamilyID: "f1", ExpiresAt: &live}},
		{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &live}, AccessToken: oauth2.MustSecret("access-2"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("stale-refresh"), FamilyID: "f2", ExpiresAt: &expired}},
	} {
		if err := store.Save(t.Context(), tok); err != nil {
			t.Fatal(err)
		}
	}
	var introspect func(context.Context, *oauth2.AuthenticatedClient, *oauth2.Token, oauth2.TokenHint) (bool, error)
	s, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer:   "https://issuer.example",
		Services: oauth2.ServerServices{Clock: now, Tokens: store, RefreshTokens: store, Clients: statusClients{}},
		CanIntrospect: func(ctx context.Context, c *oauth2.AuthenticatedClient, tok *oauth2.Token, hint oauth2.TokenHint) (bool, error) {
			if introspect == nil {
				return true, nil
			}
			return introspect(ctx, c, tok, hint)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(path, client string, form url.Values) (int, map[string]any) {
		r := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", oauth2.BasicAuth(client, "secret"))
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}
	inactive := func(name, token string) {
		t.Helper()
		if code, body := send("/introspect", "app", url.Values{"token": {token}}); code != 200 || len(body) != 1 || body["active"] != false {
			t.Error(name, code, body)
		}
	}
	inactive("placeholder", oauth2.SecretPlaceholder)
	inactive("expired refresh token", "stale-refresh")
	if code, body := send("/introspect", "app", url.Values{"token": {"refresh"}}); code != 200 || body["active"] != true || body["token_type"] != nil || body["client_id"] != "app" {
		t.Error("refresh token", code, body)
	}
	introspect = func(context.Context, *oauth2.AuthenticatedClient, *oauth2.Token, oauth2.TokenHint) (bool, error) {
		return false, nil
	}
	inactive("refused by CanIntrospect", "access")
	introspect = func(context.Context, *oauth2.AuthenticatedClient, *oauth2.Token, oauth2.TokenHint) (bool, error) {
		return false, errors.New("policy down")
	}
	if code, body := send("/introspect", "app", url.Values{"token": {"access"}}); code != 500 || body["active"] != nil {
		t.Error("failing CanIntrospect", code, body)
	}

	for name, form := range map[string]url.Values{"no token": {}, "empty token": {"token": {""}}} {
		if code, body := send("/revoke", "app", form); code != 400 || body["error"] != "invalid_request" {
			t.Error(name, code, body)
		}
	}
	if code, _ := send("/revoke", "app", url.Values{"token": {oauth2.SecretPlaceholder}}); code != 200 {
		t.Error("placeholder revocation", code)
	}
	if code, _ := send("/revoke", "other", url.Values{"token": {"access"}}); code != 200 {
		t.Error("revocation by another client", code)
	}
	if tok, err := store.GetToken(t.Context(), "access"); tok == nil || err != nil {
		t.Fatal("another client revoked the token", err)
	}
	if code, _ := send("/revoke", "app", url.Values{"token": {"access"}}); code != 200 {
		t.Error("owner revocation", code)
	}
	if tok, err := store.GetToken(t.Context(), "access"); tok != nil || err != nil {
		t.Fatal("owner revocation kept the token", err)
	}
}
