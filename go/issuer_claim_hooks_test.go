package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type claimHookRegistry struct{ budgetClients }

func (*claimHookRegistry) VerifyClientSecret(_ context.Context, c oauth2.Client, secret string) (bool, error) {
	return c.ClientID() == "app" && secret == "secret", nil
}
func TestIssuerClaimHooks(t *testing.T) {
	store, sub, clock := memoryFixture(t)
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	sub.Scope = testScope(t, "openid")
	reg := &claimHookRegistry{budgetClients{reg: oauth2.RegisteredClient{Client: sub.Client, Owner: sub.User, GrantTypes: []oauth2.GrantType{oauth2.ClientCredentialsGrantType, oauth2.PasswordGrantType}}}}
	errorOnIssue := false
	claimsCalls := 0
	opts := oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", SigningKeys: keys, ClientCredentials: &oauth2.ClientCredentialsGrant{}, Password: &oauth2.PasswordGrant{Authenticate: func(_ context.Context, _ oauth2.Client, username, password string) (oauth2.User, error) {
		if username == "owner" && password == "pw" {
			return sub.User, nil
		}
		return nil, nil
	}}, Services: oauth2.ServerServices{Clock: clock, Clients: reg, Tokens: store},
		UserClaims: func(_ context.Context, s oauth2.GrantSubject, a *oauth2.AuthenticationContext) (map[string]any, error) {
			if errorOnIssue {
				return nil, errors.New("profile unavailable")
			}
			return map[string]any{"name": "Ada", "sub": "other", "iss": "wrong", "nonce": "wrong", "exp": 0}, nil
		},
		IntrospectionClaims: func(_ context.Context, tok *oauth2.Token) (map[string]any, error) {
			claimsCalls++
			tok.Resource = "different"
			return map[string]any{"permissions": []string{"doc.read"}, "active": false, "sub": "wrong", "act": "wrong", "cnf": "wrong"}, nil
		}}
	server, err := oauth2.NewAuthorizationServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path string, form url.Values, auth string) (int, map[string]json.RawMessage) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		var v map[string]json.RawMessage
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return w.Code, v
	}
	auth := oauth2.BasicAuth(sub.Client.ClientID(), "secret")
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"openid"}}
	status, body := send("POST", "/token", form, auth)
	if status != 200 {
		t.Fatal(status, string(body["error"]))
	}
	if body["id_token"] != nil {
		t.Fatal("client owner was reported as a user sign-in")
	}
	form = url.Values{"grant_type": {"password"}, "scope": {"openid"}, "username": {"owner"}, "password": {"pw"}}
	status, body = send("POST", "/token", form, auth)
	if status != 200 {
		t.Fatal(status, body)
	}
	var id, access string
	_ = json.Unmarshal(body["id_token"], &id)
	_ = json.Unmarshal(body["access_token"], &access)
	signed, err := oauth2.VerifyJWT(id, key.Public(), oauth2.JWTVerificationOptions{Clock: clock, RequireExpiry: true})
	if err != nil || string(signed["name"]) != `"Ada"` || string(signed["sub"]) != `"u1"` || signed["nonce"] != nil {
		t.Fatal(signed, err)
	}
	status, body = send("GET", "/userinfo", nil, "Bearer "+access)
	if status != 200 || string(body["name"]) != `"Ada"` || string(body["sub"]) != `"u1"` {
		t.Fatal(status, body)
	}
	status, body = send("POST", "/userinfo", url.Values{"access_token": {access}}, "")
	if status != 200 || string(body["sub"]) != `"u1"` {
		t.Fatal("UserInfo refused an RFC 6750 section 2.2 body token", status, body)
	}
	status, body = send("POST", "/introspect", url.Values{"token": {access}}, auth)
	if status != 200 || claimsCalls != 1 || string(body["active"]) != "true" || body["cnf"] != nil || body["act"] != nil || string(body["permissions"]) != `["doc.read"]` || string(body["sub"]) != `"u1"` {
		t.Fatal(status, body, claimsCalls)
	}
	_, body = send("POST", "/introspect", url.Values{"token": {"unknown"}}, auth)
	if len(body) != 1 || claimsCalls != 1 {
		t.Fatal(body)
	}
	errorOnIssue = true
	status, body = send("POST", "/token", form, auth)
	if status != 500 || body["access_token"] != nil {
		t.Fatal(status, body)
	}
}
