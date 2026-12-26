package oauthtest_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestEndpointsRefuseThePlaceholderAsAPresentedCredential(t *testing.T) {
	ctx := t.Context()
	clock := func() time.Time { return time.Unix(1000, 0) }
	grants := []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType, oauth2.DeviceCodeGrantType}
	s, err := oauthtest.NewServer(ctx, oauthtest.ServerOptions{Clock: clock, Hasher: identity.PBKDF2PasswordHasher{Iterations: 1000}, Grants: grants})
	if err != nil {
		t.Fatal(err)
	}
	r := oauth2.RegisteredClient{Client: client("client"), GrantTypes: grants, RedirectURIs: []string{"https://client.example/callback"}}
	if err := s.Directory.AddClient(ctx, oauthtest.ClientFixture{Registration: r, Secret: "client-secret"}); err != nil {
		t.Fatal(err)
	}
	post := func(path string, form url.Values, secret string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://issuer.example"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client", secret)
		res, err := s.HTTPClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body map[string]any
		_ = json.NewDecoder(res.Body).Decode(&body)
		return res.StatusCode, body
	}
	placeholder := oauth2.SecretPlaceholder
	for _, tc := range []struct {
		name string
		form url.Values
	}{
		{"code", url.Values{"grant_type": {"authorization_code"}, "code": {placeholder}, "redirect_uri": {"https://client.example/callback"}, "code_verifier": {strings.Repeat("v", 43)}}},
		{"refresh_token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {placeholder}}},
		{"device_code", url.Values{"grant_type": {string(oauth2.DeviceCodeGrantType)}, "device_code": {placeholder}}},
	} {
		if status, body := post("/token", tc.form, "client-secret"); status != 400 || body["error"] != "invalid_grant" {
			t.Errorf("%s: %d %v", tc.name, status, body)
		}
	}
	if status, body := post("/token", url.Values{"grant_type": {"client_credentials"}}, placeholder); status != 401 || body["error"] != "invalid_client" {
		t.Errorf("client secret: %d %v", status, body)
	}
	if status, body := post("/introspect", url.Values{"token": {placeholder}}, "client-secret"); status != 200 || body["active"] != false {
		t.Errorf("introspection: %d %v", status, body)
	}
	if status, _ := post("/revoke", url.Values{"token": {placeholder}}, "client-secret"); status != 200 {
		t.Errorf("revocation: %d", status)
	}
}
