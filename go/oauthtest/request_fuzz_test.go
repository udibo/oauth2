package oauthtest_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

// FuzzServerRequests sends arbitrary forms and queries to every endpoint. No
// request a client controls may make the server panic or answer 5xx.
func FuzzServerRequests(f *testing.F) {
	for _, seed := range []struct {
		endpoint             uint8
		method, query, body  string
		authorization, ctype string
	}{
		{0, "GET", "response_type=code&client_id=client&redirect_uri=https%3A%2F%2Fclient.example%2Fcallback&scope=read&code_challenge=" + strings.Repeat("a", 43) + "&code_challenge_method=S256", "", "", ""},
		{1, "POST", "", "grant_type=client_credentials&scope=read", "Basic Y2xpZW50OmNsaWVudC1zZWNyZXQ=", "application/x-www-form-urlencoded"},
		{1, "POST", "", "grant_type=refresh_token&refresh_token=x&scope=%ZZ", "Basic Y2xpZW50OmNsaWVudC1zZWNyZXQ=", "application/x-www-form-urlencoded; charset=utf-8"},
		{2, "POST", "", "token=x&token_type_hint=refresh_token", "Basic Y2xpZW50OmNsaWVudC1zZWNyZXQ=", "application/x-www-form-urlencoded"},
		{3, "POST", "", "token=x", "Basic Y2xpZW50OmNsaWVudC1zZWNyZXQ=", "application/x-www-form-urlencoded"},
		{4, "POST", "", "client_id=client&scope=read", "", "application/x-www-form-urlencoded"},
		{1, "POST", "", "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=x&client_id=client", "Basic %%%", "application/x-www-form-urlencoded"},
	} {
		f.Add(seed.endpoint, seed.method, seed.query, seed.body, seed.authorization, seed.ctype)
	}
	paths := []string{"/authorize", "/token", "/introspect", "/revoke", "/device_authorization", "/.well-known/oauth-authorization-server"}
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	grants := []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType, oauth2.DeviceCodeGrantType}
	s, err := oauthtest.NewServer(f.Context(), oauthtest.ServerOptions{Clock: clock, Hasher: identity.PBKDF2PasswordHasher{Iterations: 1000}, Grants: grants, Scopes: []string{"read", "write", "offline_access"}})
	if err != nil {
		f.Fatal(err)
	}
	r := oauth2.RegisteredClient{Client: client("client"), GrantTypes: grants, RedirectURIs: []string{"https://client.example/callback"}}
	if err := s.Directory.AddClient(f.Context(), oauthtest.ClientFixture{Registration: r, Secret: "client-secret"}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, endpoint uint8, method, query, body, authorization, ctype string) {
		target := "https://issuer.example" + paths[int(endpoint)%len(paths)]
		if query != "" {
			target += "?" + query
		}
		req, err := http.NewRequestWithContext(t.Context(), method, target, strings.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", ctype)
		if authorization != "" {
			req.Header.Set("Authorization", authorization)
		}
		w := httptest.NewRecorder()
		s.AuthorizationServer.ServeHTTP(w, req)
		if w.Code >= 500 {
			t.Fatalf("%s %s answered %d: %s", method, target, w.Code, w.Body.String())
		}
	})
}
