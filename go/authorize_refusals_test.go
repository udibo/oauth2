package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

type authorizeRegistry struct{ fail error }

func (r *authorizeRegistry) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if r.fail != nil {
		return nil, r.fail
	}
	code := []oauth2.GrantType{oauth2.AuthorizationCodeGrantType}
	switch id {
	case "web":
		return &oauth2.RegisteredClient{Client: registeredClient(id), Public: true, GrantTypes: code, RedirectURIs: []string{"https://app.example/cb", "https://app.example/cb?code=fixed", "https://app.example/cb2"}}, nil
	case "service":
		return &oauth2.RegisteredClient{Client: registeredClient(id), GrantTypes: []oauth2.GrantType{"client_credentials"}, RedirectURIs: []string{"https://app.example/cb"}}, nil
	case "no-redirects":
		return &oauth2.RegisteredClient{Client: registeredClient(id), Public: true, GrantTypes: code}, nil
	case "alias":
		return &oauth2.RegisteredClient{Client: registeredClient("other"), Public: true, GrantTypes: code, RedirectURIs: []string{"https://app.example/cb"}}, nil
	case "rs-only":
		return &oauth2.RegisteredClient{Client: registeredClient(id), Public: true, GrantTypes: code, RedirectURIs: []string{"https://app.example/cb"}, IDTokenAlgorithm: "RS256"}, nil
	}
	return nil, nil
}
func (r *authorizeRegistry) VerifyClientSecret(context.Context, oauth2.Client, string) (bool, error) {
	return false, nil
}

type authorizeHooks struct {
	approve      func(oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error)
	authenticate func(oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error)
	consent      func(oauth2.User, oauth2.Scope) (oauth2.ConsentResult, error)
}

func authorizeServer(t *testing.T, registry *authorizeRegistry, hooks authorizeHooks, keys *oauth2.SigningKeys) *oauth2.AuthorizationServer {
	t.Helper()
	store, _, now := memoryFixture(t)
	grant := &oauth2.AuthorizationCodeGrant{}
	if hooks.authenticate != nil {
		grant.Authenticate = func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
			return hooks.authenticate(p)
		}
		if hooks.consent != nil {
			grant.Consent = func(_ context.Context, _ *http.Request, _ oauth2.AuthorizationPrompt, u oauth2.User, s oauth2.Scope) (oauth2.ConsentResult, error) {
				return hooks.consent(u, s)
			}
		}
	} else {
		approve := hooks.approve
		if approve == nil {
			approve = func(p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
				return oauth2.AuthorizationApproval{User: applicationUser{id: "u1"}, Scope: p.Scope}, nil
			}
		}
		grant.Approve = func(_ context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return approve(p)
		}
	}
	s, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", SigningKeys: keys, Services: oauth2.ServerServices{Tokens: store, AuthorizationCodes: store, Clients: registry, Clock: now}, AuthorizationCode: grant, Scopes: []string{"openid", "read", "write"}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func authorizeQuery(change func(url.Values)) string {
	q := url.Values{"response_type": {"code"}, "client_id": {"web"}, "redirect_uri": {"https://app.example/cb"}, "state": {"s"}, "scope": {"read"}, "code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256Challenge(oauth2.NewVerifier())}}
	if change != nil {
		change(q)
	}
	return q.Encode()
}

func TestAuthorizeAnswersInvalidRequestsWithoutRedirecting(t *testing.T) {
	h := authorizeServer(t, &authorizeRegistry{}, authorizeHooks{}, nil)
	post := func(contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/authorize", strings.NewReader(body))
		r.Header.Set("Content-Type", contentType)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"POST JSON":            post("application/json", `{}`),
		"POST without type":    post("", authorizeQuery(nil)),
		"POST oversized":       post("application/x-www-form-urlencoded", authorizeQuery(nil)+"&pad="+strings.Repeat("a", 70000)),
		"repeated scope":       serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Add("scope", "write") }), nil, nil),
		"duplicate client":     serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Add("client_id", "web") }), nil, nil),
		"duplicate redirect":   serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Add("redirect_uri", "https://app.example/cb2") }), nil, nil),
		"no grant type":        serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Set("client_id", "service") }), nil, nil),
		"no redirect URIs":     serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Set("client_id", "no-redirects") }), nil, nil),
		"client ID mismatch":   serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Set("client_id", "alias") }), nil, nil),
		"redirect over http":   serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Set("redirect_uri", "http://app.example/cb") }), nil, nil),
		"redirect with a code": serve(h, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Set("redirect_uri", "https://app.example/cb?code=fixed") }), nil, nil),
	} {
		if w.Code < 400 || w.Header().Get("Location") != "" {
			t.Error(name, w.Code, w.Header().Get("Location"))
		}
	}
	if w := serve(h, "PUT", "/authorize", nil, nil); w.Code != 405 || w.Header().Get("Allow") != "GET, POST" {
		t.Error("PUT", w.Code, w.Header())
	}
	broken := authorizeServer(t, &authorizeRegistry{fail: errors.New("registry down")}, authorizeHooks{}, nil)
	if w := serve(broken, "GET", "/authorize?"+authorizeQuery(nil), nil, nil); w.Code < 500 {
		t.Error("registry failure", w.Code)
	}
	canceled := &authorizeRegistry{fail: context.Canceled}
	if w := serve(authorizeServer(t, canceled, authorizeHooks{}, nil), "GET", "/authorize?"+authorizeQuery(nil), nil, nil); w.Body.Len() != 0 {
		t.Error("answered a canceled lookup", w.Code)
	}
}

func redirectedError(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	u, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != 302 {
		return ""
	}
	return u.Query().Get("error")
}

func TestAuthorizeRedirectsRefusedRequests(t *testing.T) {
	h := authorizeServer(t, &authorizeRegistry{}, authorizeHooks{}, nil)
	for name, tc := range map[string]struct {
		change func(url.Values)
		want   string
	}{
		"token response type": {func(q url.Values) { q.Set("response_type", "token") }, "unsupported_response_type"},
		"fragment mode":       {func(q url.Values) { q.Set("response_mode", "fragment") }, "invalid_request"},
		"openid without keys": {func(q url.Values) { q.Set("scope", "openid") }, "invalid_scope"},
	} {
		if got := redirectedError(t, serve(h, "GET", "/authorize?"+authorizeQuery(tc.change), nil, nil)); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	key, _ := oauth2.GenerateSigningKey("ES256")
	keys, _ := oauth2.NewSigningKeys(key)
	withKeys := authorizeServer(t, &authorizeRegistry{}, authorizeHooks{}, keys)
	if got := redirectedError(t, serve(withKeys, "GET", "/authorize?"+authorizeQuery(func(q url.Values) { q.Set("client_id", "rs-only"); q.Set("scope", "openid") }), nil, nil)); got != "invalid_scope" {
		t.Error("client algorithm the issuer cannot sign", got)
	}
}

func TestAuthorizeRefusesInconsistentApplicationAnswers(t *testing.T) {
	read, _ := oauth2.ParseScope("read")
	readWrite, _ := oauth2.ParseScope("read write")
	user := applicationUser{id: "u1"}
	for name, hooks := range map[string]authorizeHooks{
		"approval fails": {approve: func(oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{}, errors.New("login down")
		}},
		"approval without a user": {approve: func(p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: applicationUser{}, Scope: p.Scope}, nil
		}},
		"user named like a client": {approve: func(p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: applicationUser{id: "web"}, Scope: p.Scope}, nil
		}},
		"user named like another client": {approve: func(p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: applicationUser{id: "service"}, Scope: p.Scope}, nil
		}},
		"approval widens scope": {approve: func(oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: user, Scope: readWrite}, nil
		}},
		"login fails": {authenticate: func(oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
			return oauth2.AuthenticationResult{}, errors.New("login down")
		}},
		"login answers twice": {authenticate: func(oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
			return oauth2.AuthenticationResult{User: user, Interaction: http.NotFoundHandler()}, nil
		}},
		"consent fails": {authenticate: func(oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
			return oauth2.AuthenticationResult{User: user}, nil
		}, consent: func(oauth2.User, oauth2.Scope) (oauth2.ConsentResult, error) {
			return oauth2.ConsentResult{}, errors.New("consent down")
		}},
		"consent answers twice": {authenticate: func(oauth2.AuthorizationPrompt) (oauth2.AuthenticationResult, error) {
			return oauth2.AuthenticationResult{User: user}, nil
		}, consent: func(oauth2.User, oauth2.Scope) (oauth2.ConsentResult, error) {
			return oauth2.ConsentResult{Approved: true, Scope: read, Interaction: http.NotFoundHandler()}, nil
		}},
	} {
		w := serve(authorizeServer(t, &authorizeRegistry{}, hooks, nil), "GET", "/authorize?"+authorizeQuery(nil), nil, nil)
		if loc := w.Header().Get("Location"); strings.Contains(loc, "code=") || w.Code == 200 {
			t.Error(name, w.Code, loc)
		}
	}
}

func TestGenerateAuthorizationCodeRefusesUnsafeApprovals(t *testing.T) {
	read, _ := oauth2.NewScope("read")
	openid, _ := oauth2.NewScope("openid")
	unknown, _ := oauth2.NewScope("admin")
	approval := func(change func(*oauth2.AuthorizationCode)) oauth2.AuthorizationCode {
		code := oauth2.AuthorizationCode{GrantSubject: oauth2.GrantSubject{Client: registeredClient("web"), User: applicationUser{id: "u1"}, Scope: read}, RedirectURI: "https://app.example/cb", Challenge: oauth2.S256Challenge(oauth2.NewVerifier())}
		if change != nil {
			change(&code)
		}
		return code
	}
	s := authorizeServer(t, &authorizeRegistry{}, authorizeHooks{}, nil)
	if code, err := s.GenerateAuthorizationCode(t.Context(), approval(nil)); err != nil || code.Code.Expose() == "" {
		t.Fatal(code, err)
	}
	for name, change := range map[string]func(*oauth2.AuthorizationCode){
		"no user":             func(c *oauth2.AuthorizationCode) { c.User = nil },
		"no client":           func(c *oauth2.AuthorizationCode) { c.Client = nil },
		"unknown client":      func(c *oauth2.AuthorizationCode) { c.Client = registeredClient("nobody") },
		"client alias":        func(c *oauth2.AuthorizationCode) { c.Client = registeredClient("alias") },
		"no code grant":       func(c *oauth2.AuthorizationCode) { c.Client = registeredClient("service") },
		"redirect over http":  func(c *oauth2.AuthorizationCode) { c.RedirectURI = "http://app.example/cb" },
		"unregistered":        func(c *oauth2.AuthorizationCode) { c.RedirectURI = "https://app.example/elsewhere" },
		"omitted of several":  func(c *oauth2.AuthorizationCode) { c.RedirectURIOmitted = true },
		"user is a client":    func(c *oauth2.AuthorizationCode) { c.User = applicationUser{id: "web"} },
		"empty user ID":       func(c *oauth2.AuthorizationCode) { c.User = applicationUser{} },
		"scope not served":    func(c *oauth2.AuthorizationCode) { c.Scope = unknown },
		"openid without keys": func(c *oauth2.AuthorizationCode) { c.Scope = openid },
		"no challenge":        func(c *oauth2.AuthorizationCode) { c.Challenge = "" },
		"plain challenge":     func(c *oauth2.AuthorizationCode) { c.ChallengeMethod = "plain" },
	} {
		if code, err := s.GenerateAuthorizationCode(t.Context(), approval(change)); err == nil {
			t.Error(name, code)
		}
	}
	failing := authorizeServer(t, &authorizeRegistry{fail: errors.New("registry down")}, authorizeHooks{}, nil)
	if _, err := failing.GenerateAuthorizationCode(t.Context(), approval(nil)); err == nil || !strings.Contains(err.Error(), "registry down") {
		t.Error(err)
	}
}
