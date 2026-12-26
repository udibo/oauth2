package oauthtest_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestMemoryIssuerFixture(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(1000, 0) }
	const callback = "https://client.example/callback"
	s, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{Clock: clock, Hasher: identity.PBKDF2PasswordHasher{Iterations: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	usr := user{"person", "name"}
	if err := s.Directory.AddUser(ctx, oauthtest.UserFixture{User: usr}); err != nil {
		t.Fatal(err)
	}
	r := oauth2.RegisteredClient{Client: client("client"), GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType}, RedirectURIs: []string{callback}}
	if err := s.Directory.AddClient(ctx, oauthtest.ClientFixture{Registration: r, Secret: "client-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Directory.AddUser(ctx, oauthtest.UserFixture{User: user{"client", "collision"}}); err == nil {
		t.Fatal("colliding user was admitted")
	}
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "client", ClientSecret: oauth2.MustSecret("client-secret"), Clock: clock, HTTPClient: s.HTTPClient})
	if err != nil {
		t.Fatal(err)
	}
	machine, err := c.ClientCredentialsToken(ctx, oauth2.Scope{})
	if err != nil || machine.AccessToken.Expose() == "" {
		t.Fatal("machine token", err)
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
	if res.StatusCode != http.StatusFound {
		t.Fatal(res.Status)
	}
	token, err := a.Callback(ctx, res.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := s.Tokens.GetToken(ctx, token.AccessToken.Expose())
	if err != nil || record == nil || record.User.UserID() != usr.UserID() {
		t.Fatal("code exchange subject", err)
	}
	for _, target := range []string{"https://outside.example/token", "https://issuer.example/authorize"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", target, nil)
		if res, err := s.HTTPClient.Do(req); err == nil {
			res.Body.Close()
			t.Fatal("dispatched a request outside the fixture transport")
		}
	}
}
