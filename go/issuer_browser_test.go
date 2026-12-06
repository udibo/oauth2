package oauth2_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

type browserClients struct{ authRegistry }

func (*browserClients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if id != "app" {
		return nil, nil
	}
	return &oauth2.RegisteredClient{Client: registeredClient(id), Public: true, GrantTypes: []oauth2.GrantType{"authorization_code"}, RedirectURIs: []string{"https://preview-*.example.org/cb"}, PostLogoutRedirectURIs: []string{"https://app.example/bye"}}, nil
}
func TestBrowserIssuer(t *testing.T) {
	store, sub, now := memoryFixture(t)
	const issuer = "https://issuer.example"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	current := jose.JSONWebKey{Key: newKey, KeyID: "two", Algorithm: "ES256", Use: "sig"}
	previous := jose.JSONWebKey{Key: key.Public(), KeyID: "one", Algorithm: "ES256", Use: "sig"}
	keys, err := oauth2.NewRotatingSigningKeys([]jose.JSONWebKey{current}, []jose.JSONWebKey{previous, current, previous})
	if err != nil {
		t.Fatal(err)
	}
	logouts := 0
	grant := &oauth2.AuthorizationCodeGrant{Approve: func(_ context.Context, _ *http.Request, prompt oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
		if prompt.RedirectURI != "https://preview-one.example.org/cb" {
			t.Fatalf("validated redirect URI %q", prompt.RedirectURI)
		}
		return oauth2.AuthorizationApproval{User: sub.User}, nil
	}}
	s, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: issuer, SigningKeys: keys,
		Services:          oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: &browserClients{}, Clock: now},
		AuthorizationCode: grant, IsPublicSuffix: oauth2.IsPublicSuffix, ClaimsSupported: []string{"email"}, ACRValues: []string{"urn:example:verified"},
		EndSession: func(_ context.Context, _ *http.Request, user string) error {
			if user != sub.User.UserID() {
				t.Error("wrong subject")
			}
			logouts++
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	issue := func(t *testing.T) string {
		t.Helper()
		q := url.Values{"state": {"test-state"}, "client_id": {"app"}, "redirect_uri": {"https://preview-one.example.org/cb"}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}}
		w := send("GET", "/authorize?"+q.Encode(), "")
		u, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != 302 || u.Host != "preview-one.example.org" || u.Query().Get("code") == "" {
			t.Fatalf("issue: %d %v %v", w.Code, u, err)
		}
		return u.Query().Get("code")
	}
	t.Run("[contract:authorization-code-service/generatecode-returns-unique-strings]", func(t *testing.T) {
		first, second := issue(t), issue(t)
		if first == second {
			t.Fatal("repeated authorization code")
		}
	})
	t.Run("[contract:authorization-code-service/expiresat-returns-future-date]", func(t *testing.T) {
		c, err := store.GetAuthorizationCode(t.Context(), issue(t))
		if err != nil || c == nil || !c.ExpiresAt.After(now()) {
			t.Fatal("missing future expiry", err)
		}
	})
	var published jose.JSONWebKeySet
	if err := json.Unmarshal(send("GET", "/jwks", "").Body.Bytes(), &published); err != nil || len(published.Keys) != 2 {
		t.Fatal("invalid rotation JWKS", err)
	}
	for i, kid := range []string{"two", "one"} {
		if published.Keys[i].KeyID != kid || !published.Keys[i].IsPublic() {
			t.Fatal("unexpected published key", i)
		}
	}
	var doc struct {
		Claims []string `json:"claims_supported"`
		ACR    []string `json:"acr_values_supported"`
	}
	if err := json.Unmarshal(send("GET", "/.well-known/openid-configuration", "").Body.Bytes(), &doc); err != nil || !slices.Equal(doc.Claims, []string{"email"}) || !slices.Equal(doc.ACR, []string{"urn:example:verified"}) {
		t.Fatal(doc, err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithType("JWT").WithHeader("kid", "one"))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := json.Marshal(map[string]any{"aud": "app", "sub": sub.User.UserID(), "iss": issuer, "exp": now().Unix() + 60})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := signer.Sign(claims)
	if err != nil {
		t.Fatal(err)
	}
	hint, err := signed.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	q := url.Values{"id_token_hint": {hint}, "state": {"abc"}, "post_logout_redirect_uri": {"https://app.example/bye"}}
	for _, method := range []string{"GET", "POST"} {
		path, body := "/end_session", q.Encode()
		if method == "GET" {
			path += "?" + body
			body = ""
		}
		w := send(method, path, body)
		if w.Code != 302 || w.Header().Get("Location") != "https://app.example/bye?state=abc" {
			t.Fatalf("%s logout: %d %v", method, w.Code, w.Body)
		}
	}
	if w := send("POST", "/end_session?state=again", q.Encode()); w.Code != 400 {
		t.Fatal("duplicate state accepted")
	}
	q.Set("post_logout_redirect_uri", "https://other.example/bye")
	if w := send("POST", "/end_session", q.Encode()); w.Code != 400 || w.Header().Get("Location") != "" {
		t.Fatal("unregistered redirect accepted")
	}
	if logouts != 2 {
		t.Fatal("unexpected logout side effects", logouts)
	}
}
