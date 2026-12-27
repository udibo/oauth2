package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestPKCERegistration(t *testing.T) {
	store, sub, now := memoryFixture(t)
	v := oauth2.NewVerifier()
	if !oauth2.VerifyCodeChallenge(v, oauth2.S256Challenge(v), "") || oauth2.VerifyCodeChallenge(v, v, "plain") || oauth2.VerifyCodeChallenge(v, oauth2.S256Challenge(v), "other") {
		t.Fatal("default verifier method")
	}
	extra := oauth2.ChallengeMethods{"custom": func(v string) string { return "custom:" + oauth2.S256Challenge(v) }}
	opts := oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", IsPublicSuffix: oauth2.IsPublicSuffix,
		Services: oauth2.ServerServices{Clock: now, Clients: &browserClients{}, Tokens: store, AuthorizationCodes: store},
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{ExtraChallengeMethods: extra, Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: sub.User}, nil
		}}}
	server, err := oauth2.NewAuthorizationServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	delete(extra, "custom")
	extra["unsafe"] = func(string) string { return "" }
	send := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	var meta map[string]json.RawMessage
	var methods []string
	if err = json.Unmarshal(send("GET", "/.well-known/oauth-authorization-server", "").Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(meta["code_challenge_methods_supported"], &methods); err != nil || !slices.Equal(methods, []string{"S256", "custom"}) {
		t.Fatal(methods, err)
	}
	const callback = "https://preview-one.example.org/cb"
	for _, tc := range []struct {
		method, challenge string
		allow             bool
	}{
		{"omitted", oauth2.S256Challenge(v), true}, {"custom", "custom:" + oauth2.S256Challenge(v), true}, {"custom", "", false}, {"", oauth2.S256Challenge(v), false},
		{"plain", v, false}, {"unsafe", "unused", false}, {"S256", "short", false},
	} {
		q := url.Values{"state": {"test-state"}, "response_type": {"code"}, "redirect_uri": {callback}, "client_id": {"app"}, "code_challenge": {tc.challenge}}
		if tc.method != "omitted" {
			q.Set("code_challenge_method", tc.method)
		}
		w := send("GET", "/authorize?"+q.Encode(), "")
		u, err := w.Result().Location()
		if err != nil || w.Code != 302 {
			t.Fatal(w.Code, err)
		}
		code := u.Query().Get("code")
		if !tc.allow {
			if code != "" || u.Query().Get("error") != "invalid_request" {
				t.Fatalf("accepted %q", tc.method)
			}
			continue
		}
		if code == "" {
			t.Fatalf("authorize method %q: %q", tc.method, u.Query().Get("error"))
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "client_id": {"app"}, "code_verifier": {v}}
		if w := send("POST", "/token", form.Encode()); w.Code != 200 {
			t.Fatal(tc.method, w.Code, w.Body)
		}
	}
	opts.AuthorizationCode.ExtraChallengeMethods = oauth2.ChallengeMethods{"S256": func(string) string { return "fixed" }}
	if _, err := oauth2.NewAuthorizationServer(opts); err == nil {
		t.Fatal("replaced the built-in method")
	}
}

func TestAuthorizationRequestRefusals(t *testing.T) {
	store, _, now := memoryFixture(t)
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer: "https://issuer.example", IsPublicSuffix: oauth2.IsPublicSuffix,
		Services: oauth2.ServerServices{Clock: now, Clients: &browserClients{}, Tokens: store, AuthorizationCodes: store},
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			t.Fatal("invalid request reached the approval callback")
			return oauth2.AuthorizationApproval{}, nil
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, field, value, code, detail string }{
		{"missing state", "state", "", "invalid_request", "state required"},
		{"empty state", "state", "empty", "invalid_request", "state required"},
		{"missing response type", "response_type", "", "invalid_request", "response_type required"},
		{"missing challenge", "code_challenge", "", "invalid_request", "code_challenge required"},
		{"unsupported request object", "request", "unsupported", "request_not_supported", ""},
		{"unregistered redirect", "redirect_uri", "https://unregistered.example/cb", "unauthorized_client", "redirect_uri not authorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const callback = "https://preview-one.example.org/cb"
			q := url.Values{"response_type": {"code"}, "client_id": {"app"}, "redirect_uri": {callback}, "state": {"test-state"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}}
			switch tc.value {
			case "":
				q.Del(tc.field)
			case "empty":
				q.Set(tc.field, "")
			default:
				q.Set(tc.field, tc.value)
			}
			if tc.field == "request" {
				q.Del("state")
			}
			w := httptest.NewRecorder()
			server.ServeHTTP(w, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
			if tc.field == "redirect_uri" {
				var body struct {
					Code   string `json:"error"`
					Detail string `json:"error_description"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" || body.Code != tc.code || body.Detail != tc.detail {
					t.Fatal(w.Code, w.Header(), w.Body.String(), err)
				}
				return
			}
			location, err := w.Result().Location()
			if err != nil || w.Code != http.StatusFound {
				t.Fatal(w.Code, err)
			}
			params := location.Query()
			if location.Scheme+"://"+location.Host+location.Path != callback || params.Get("error") != tc.code || !strings.Contains(params.Get("error_description"), tc.detail) || params.Has("code") || params.Get("iss") != "https://issuer.example" || params.Has("state") != (q.Get("state") != "") {
				t.Fatal(location)
			}
		})
	}
}

func TestPKCEIsRequiredUnlessTheGrantMakesItOptional(t *testing.T) {
	const callback = "https://preview-one.example.org/cb"
	v := oauth2.NewVerifier()
	for _, tc := range []struct {
		name           string
		optional       bool
		authorize      url.Values
		verifier       *string
		authorizeError string
		tokenStatus    int
		tokenError     string
	}{
		{"required: no challenge", false, url.Values{}, nil, "invalid_request", 0, ""},
		{"optional: no challenge, no verifier", true, url.Values{}, nil, "", 200, ""},
		{"optional: no nonce", true, url.Values{"nonce": {""}}, nil, "invalid_request", 0, ""},
		{"optional: method without challenge", true, url.Values{"code_challenge_method": {"S256"}}, nil, "invalid_request", 0, ""},
		{"optional: empty challenge", true, url.Values{"code_challenge": {""}}, nil, "invalid_request", 0, ""},
		{"optional: challenge still needs its verifier", true, url.Values{"code_challenge": {oauth2.S256Challenge(v)}}, nil, "", 400, "invalid_request"},
		{"optional: challenge and verifier", true, url.Values{"code_challenge": {oauth2.S256Challenge(v)}}, &v, "", 200, ""},
		{"optional: challenge and the wrong verifier", true, url.Values{"code_challenge": {oauth2.S256Challenge(v)}}, new(oauth2.NewVerifier()), "", 400, "invalid_grant"},
		{"optional: verifier for a code without a challenge", true, url.Values{}, &v, "", 400, "invalid_grant"},
		{"optional: empty verifier", true, url.Values{}, new(""), "", 400, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, sub, now := memoryFixture(t)
			server := pkceServer(t, store, sub.User, now, tc.optional)
			q := url.Values{"state": {"test-state"}, "response_type": {"code"}, "redirect_uri": {callback}, "client_id": {"app"}, "scope": {"openid"}, "nonce": {"n1"}}
			for k, values := range tc.authorize {
				q[k] = values
			}
			w := httptest.NewRecorder()
			server.ServeHTTP(w, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
			u, err := w.Result().Location()
			if err != nil {
				t.Fatal(w.Code, err)
			}
			if got := u.Query().Get("error"); got != tc.authorizeError {
				t.Fatalf("authorize error %q, want %q", got, tc.authorizeError)
			}
			if tc.authorizeError != "" {
				return
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {callback}, "client_id": {"app"}}
			if tc.verifier != nil {
				form.Set("code_verifier", *tc.verifier)
			}
			r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetBasicAuth("app", "secret")
			w = httptest.NewRecorder()
			server.ServeHTTP(w, r)
			var body struct{ Error string }
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if w.Code != tc.tokenStatus || body.Error != tc.tokenError {
				t.Fatalf("token %d %q, want %d %q", w.Code, body.Error, tc.tokenStatus, tc.tokenError)
			}
		})
	}
}

func TestAuthorizationRequestsIgnoreParametersTheServerDoesNotUse(t *testing.T) {
	const callback = "https://preview-one.example.org/cb"
	store, sub, now := memoryFixture(t)
	server := pkceServer(t, store, sub.User, now, false)
	for _, name := range []string{"claims", "id_token_hint", "dpop_jkt", "authorization_details"} {
		q := url.Values{"state": {"s"}, "response_type": {"code"}, "redirect_uri": {callback}, "client_id": {"app"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}, name: {"x"}}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
		u, err := w.Result().Location()
		if err != nil || u.Query().Get("code") == "" {
			t.Errorf("%s: %d %v", name, w.Code, u)
		}
	}
}

func TestOptionalPKCERejectsStoredCodesWithoutAnOIDCBinding(t *testing.T) {
	for _, tc := range []struct{ scope, nonce string }{{"openid", ""}, {"read", "n1"}} {
		t.Run(tc.scope, func(t *testing.T) {
			store, sub, now := memoryFixture(t)
			server := pkceServer(t, store, sub.User, now, true)
			sub.Scope = testScope(t, tc.scope)
			const redirect = "https://preview-one.example.org/cb"
			code := oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret("legacy"), RedirectURI: redirect, Nonce: tc.nonce, ExpiresAt: now().Add(time.Minute)}
			if err := store.SaveAuthorizationCode(t.Context(), code); err != nil {
				t.Fatal(err)
			}
			form := url.Values{"grant_type": {"authorization_code"}, "code": {"legacy"}, "redirect_uri": {redirect}}
			r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.SetBasicAuth("app", "secret")
			w := httptest.NewRecorder()
			server.ServeHTTP(w, r)
			if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_grant") {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}

func TestTurningPKCEBackOnRefusesStoredCodesWithoutAChallenge(t *testing.T) {
	const callback = "https://preview-one.example.org/cb"
	store, sub, now := memoryFixture(t)
	serverWith := func(optional bool) *oauth2.AuthorizationServer { return pkceServer(t, store, sub.User, now, optional) }
	q := url.Values{"state": {"s"}, "response_type": {"code"}, "redirect_uri": {callback}, "client_id": {"app"}, "scope": {"openid"}, "nonce": {"n1"}}
	w := httptest.NewRecorder()
	serverWith(true).ServeHTTP(w, httptest.NewRequest("GET", "/authorize?"+q.Encode(), nil))
	u, err := w.Result().Location()
	if err != nil || u.Query().Get("code") == "" {
		t.Fatal(w.Code, u)
	}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {u.Query().Get("code")}, "redirect_uri": {callback}, "client_id": {"app"}}
	r := httptest.NewRequest("POST", "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("app", "secret")
	w = httptest.NewRecorder()
	serverWith(false).ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_request") {
		t.Fatalf("PKCE-required server exchanged a code without a challenge: %d %s", w.Code, w.Body)
	}
}

type pkceClients struct{ browserClients }

func (c *pkceClients) LookupClient(ctx context.Context, id string) (*oauth2.RegisteredClient, error) {
	reg, err := c.browserClients.LookupClient(ctx, id)
	if reg != nil {
		reg.Public = false
	}
	return reg, err
}

func (*pkceClients) VerifyClientSecret(_ context.Context, c oauth2.Client, secret string) (bool, error) {
	return c.ClientID() == "app" && secret == "secret", nil
}

func pkceServer(t *testing.T, store *oauth2.MemoryTokenStore, user oauth2.User, now oauth2.Clock, optional bool) *oauth2.AuthorizationServer {
	t.Helper()
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", SigningKeys: keys, IsPublicSuffix: oauth2.IsPublicSuffix,
		Services: oauth2.ServerServices{Clock: now, Clients: &pkceClients{}, Tokens: store, AuthorizationCodes: store},
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{PKCEOptional: optional, Approve: func(_ context.Context, _ *http.Request, prompt oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: user, Scope: prompt.Scope}, nil
		}}})
	if err != nil {
		t.Fatal(err)
	}
	return server
}
