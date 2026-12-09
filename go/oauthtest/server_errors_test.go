package oauthtest_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestNewServerRefusesBadOptions(t *testing.T) {
	for name, o := range map[string]oauthtest.ServerOptions{
		"http issuer":        {Issuer: "http://issuer.example", Hasher: cheapHasher, Clock: time.Now},
		"issuer with a path": {Issuer: "https://issuer.example/tenant", Hasher: cheapHasher, Clock: time.Now},
		"unparsable issuer":  {Issuer: "https://[::1", Hasher: cheapHasher, Clock: time.Now},
		"bad fixture":        {Hasher: cheapHasher, Clock: time.Now, Users: []oauthtest.UserFixture{{}}},
		"duplicate grant":    {Hasher: cheapHasher, Clock: time.Now, Grants: []oauth2.GrantType{oauth2.RefreshTokenGrantType, oauth2.RefreshTokenGrantType}},
		"unsupported grant":  {Hasher: cheapHasher, Clock: time.Now, Grants: []oauth2.GrantType{oauth2.TokenExchangeGrantType}},
		"no clock":           {Hasher: cheapHasher},
		"invalid scope name": {Hasher: cheapHasher, Clock: time.Now, Scopes: []string{"has space"}},
	} {
		if s, err := oauthtest.NewServer(t.Context(), o); err == nil || s != nil {
			t.Errorf("%s: NewServer succeeded", name)
		}
	}
	if _, err := oauthtest.NewServer(t.Context(), oauthtest.ServerOptions{Issuer: "https://issuer.example/", Hasher: cheapHasher, Clock: time.Now}); err != nil {
		t.Fatalf("a trailing slash on the issuer was refused: %v", err)
	}
}

func TestServerPasswordGrantAuthenticatesDirectoryUsers(t *testing.T) {
	s, err := oauthtest.NewServer(t.Context(), oauthtest.ServerOptions{
		Hasher: cheapHasher, Clock: time.Now,
		Grants: []oauth2.GrantType{oauth2.PasswordGrantType},
		Users:  []oauthtest.UserFixture{{User: user{"u", "reader"}, Username: "reader", Password: "pw"}},
		Clients: []oauthtest.ClientFixture{{
			Registration: oauth2.RegisteredClient{Client: client("app"), GrantTypes: []oauth2.GrantType{oauth2.PasswordGrantType}},
			Secret:       "app-secret",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	token := func(password string) (int, map[string]any) {
		form := url.Values{"grant_type": {"password"}, "username": {"reader"}, "password": {password}}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://issuer.example/token", strings.NewReader(form.Encode()))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("app", "app-secret")
		res, err := s.HTTPClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return res.StatusCode, body
	}
	if status, body := token("pw"); status != http.StatusOK || body["access_token"] == nil {
		t.Fatalf("right password: %d %v", status, body)
	}
	if status, body := token("wrong"); status != http.StatusBadRequest || body["error"] != "invalid_grant" {
		t.Fatalf("wrong password: %d %v", status, body)
	}
}

func TestServerAuthorizeChecksItsRequest(t *testing.T) {
	s, err := oauthtest.NewServer(t.Context(), oauthtest.ServerOptions{Hasher: cheapHasher, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authorize(t.Context(), "https://issuer.example/token", nil); err == nil {
		t.Fatal("Authorize accepted a path other than /authorize")
	}
	if _, err := s.Authorize(t.Context(), "://bad", nil); err == nil {
		t.Fatal("Authorize accepted an unparsable target")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Authorize(ctx, "https://issuer.example/authorize", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Authorize with a cancelled context: %v", err)
	}
}

func TestServerAuthorizeApprovesAsTheChosenUserOrRefusesWithoutOne(t *testing.T) {
	ctx := t.Context()
	const callback = "https://client.example/callback"
	s, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{
		Hasher: cheapHasher, Clock: time.Now,
		Clients: []oauthtest.ClientFixture{{Registration: oauth2.RegisteredClient{
			Client:       client("spa"),
			Public:       true,
			GrantTypes:   []oauth2.GrantType{oauth2.AuthorizationCodeGrantType},
			RedirectURIs: []string{callback},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "spa", Clock: time.Now, HTTPClient: s.HTTPClient})
	if err != nil {
		t.Fatal(err)
	}
	a, err := c.Authorize(ctx, callback, oauth2.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.Authorize(ctx, a.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if location := res.Header.Get("Location"); res.StatusCode == http.StatusFound && strings.Contains(location, "code=") {
		t.Fatalf("approved without a seeded user: %s", location)
	}

	chosen := user{"chosen", ""}
	if err := s.Directory.AddUser(ctx, oauthtest.UserFixture{User: user{"first", ""}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Directory.AddUser(ctx, oauthtest.UserFixture{User: chosen}); err != nil {
		t.Fatal(err)
	}
	a, err = c.Authorize(ctx, callback, oauth2.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	res, err = s.Authorize(ctx, a.URL, chosen)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	token, err := a.Callback(ctx, res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := s.Tokens.GetToken(ctx, token.AccessToken.Expose())
	if err != nil || record == nil || record.User.UserID() != "chosen" {
		t.Fatalf("the token is not the chosen user's: %v %v", record, err)
	}
}

func TestServerHTTPClientDoesNotFollowRedirects(t *testing.T) {
	s, err := oauthtest.NewServer(t.Context(), oauthtest.ServerOptions{Hasher: cheapHasher, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.HTTPClient.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("CheckRedirect = %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://user:pw@issuer.example/jwks", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.HTTPClient.Do(req); err == nil {
		t.Fatal("a request with user information reached the issuer")
	}
}
