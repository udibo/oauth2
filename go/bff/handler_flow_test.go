package bff_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

const browserOrigin = "https://app.example"

func flowHandler(t *testing.T, change func(*bff.Options)) *bff.Handler {
	t.Helper()
	mux := http.NewServeMux()
	issuer := httptest.NewServer(mux)
	t.Cleanup(issuer.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token", "revocation_endpoint": issuer.URL + "/revoke"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "expires_in": 300})
	})
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer.URL, ClientID: "app", Clock: clock, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	o := bff.Options{Origin: browserOrigin, Client: client, Clock: clock, Sessions: store}
	if change != nil {
		change(&o)
	}
	h, err := bff.New(o)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func serve(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func errorCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct{ Error string }
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(w.Code, w.Body.String(), err)
	}
	return body.Error
}

func startLogin(t *testing.T, h http.Handler) (string, []*http.Cookie) {
	t.Helper()
	w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/login", nil))
	target, err := url.Parse(w.Header().Get("Location"))
	if err != nil || w.Code != 302 || target.Query().Get("state") == "" {
		t.Fatal("login did not start", w.Code, err)
	}
	return target.Query().Get("state"), w.Result().Cookies()
}

func TestLoginAppliesTheApplicationsLoginOptions(t *testing.T) {
	scope, err := oauth2.ParseScope("openid email")
	if err != nil {
		t.Fatal(err)
	}
	h := flowHandler(t, func(o *bff.Options) {
		o.LoginOptions = func(_ context.Context, r *http.Request) (oauth2.StoredAuthorizationOptions, error) {
			if r.URL.Query().Get("fail") != "" {
				return oauth2.StoredAuthorizationOptions{}, errors.New("application refused")
			}
			return oauth2.StoredAuthorizationOptions{Scope: scope, Extra: map[string]string{"ui_locales": "fr"}}, nil
		}
	})
	w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/login", nil))
	target, _ := url.Parse(w.Header().Get("Location"))
	if q := target.Query(); w.Code != 302 || q.Get("scope") != "openid email" || q.Get("ui_locales") != "fr" {
		t.Fatal("login options ignored", w.Code, target)
	}
	w = serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/login?fail=1", nil))
	if w.Code != 502 || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
		t.Fatal("application failure started a sign-in", w.Code)
	}
}

func TestLoginAnswersServerErrorWhenTheIssuerIsUnreachable(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "http://127.0.0.1:1", ClientID: "app", Clock: clock, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, _ := bff.NewMemorySessionStore(clock, time.Hour)
	h, err := bff.New(bff.Options{Origin: browserOrigin, Client: client, Clock: clock, Sessions: store})
	if err != nil {
		t.Fatal(err)
	}
	w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/login", nil))
	if w.Code != 500 || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
		t.Fatal("unreachable issuer", w.Code, w.Body.String())
	}
}

func TestCallbackRelaysOnlyKnownUpstreamRefusals(t *testing.T) {
	h := flowHandler(t, nil)
	for code, want := range map[string]string{"access_denied": "access_denied", "temporarily_unavailable": "temporarily_unavailable", "invalid_scope": "invalid_scope", "made_up": "invalid_request"} {
		state, cookies := startLogin(t, h)
		r := httptest.NewRequest("GET", browserOrigin+"/auth/callback?error="+code+"&error_description=upstream+text&state="+state, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := serve(h, r)
		if got := errorCode(t, w); w.Code != 400 || got != want {
			t.Errorf("%s: %d %s, want 400 %s", code, w.Code, got, want)
		}
	}
	w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/callback?code=x&state=y", nil))
	if w.Code != 400 || errorCode(t, w) != "invalid_request" {
		t.Fatal("callback without a pending cookie", w.Code)
	}
}

func TestCallbackErrorHookReceivesTheRefusal(t *testing.T) {
	var got bff.CallbackError
	h := flowHandler(t, func(o *bff.Options) {
		o.OnCallbackError = func(w http.ResponseWriter, _ *http.Request, e bff.CallbackError) {
			got = e
			w.WriteHeader(299)
		}
	})
	state, cookies := startLogin(t, h)
	r := httptest.NewRequest("GET", browserOrigin+"/auth/callback?error=login_required&state="+state, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	if w := serve(h, r); w.Code != 299 || got.Code != "login_required" || got.Description != "the authorization server refused the sign-in" {
		t.Fatal(w.Code, got)
	}
	if w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/callback?code=x", nil)); w.Code != 299 || got.Code != "invalid_request" {
		t.Fatal(w.Code, got)
	}
}

func TestUnavailableSignInStorageIsTemporary(t *testing.T) {
	var hooked bff.CallbackError
	for _, broken := range []func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error){
		func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error) {
			return nil, errors.New("down")
		},
		func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error) { return nil, nil },
	} {
		h := flowHandler(t, func(o *bff.Options) { o.ResolveAuthRequests = broken })
		if w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/login", nil)); w.Code != 503 || errorCode(t, w) != "temporarily_unavailable" {
			t.Fatal("login", w.Code)
		}
		if w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/callback?code=x&state=y", nil)); w.Code != 503 {
			t.Fatal("callback", w.Code)
		}
		h = flowHandler(t, func(o *bff.Options) {
			o.ResolveAuthRequests = broken
			o.OnCallbackError = func(w http.ResponseWriter, _ *http.Request, e bff.CallbackError) { hooked = e; w.WriteHeader(299) }
		})
		if w := serve(h, httptest.NewRequest("GET", browserOrigin+"/auth/callback?code=x&state=y", nil)); w.Code != 299 || hooked.Code != "temporarily_unavailable" {
			t.Fatal("callback hook", w.Code, hooked)
		}
	}
}

func TestProxyAndUnknownRoutes(t *testing.T) {
	h := flowHandler(t, func(o *bff.Options) { o.ProxyBase = "https://api.example" })
	options := httptest.NewRequest("OPTIONS", browserOrigin+"/api/items", nil)
	options.Header.Set("Origin", browserOrigin)
	if w := serve(h, options); w.Code != 405 {
		t.Fatal("proxy OPTIONS", w.Code)
	}
	options.Header.Del("Origin")
	if w := serve(h, options); w.Code != 403 || errorCode(t, w) != "forbidden_origin" {
		t.Fatal("cross-origin OPTIONS", w.Code)
	}
	if w := serve(h, httptest.NewRequest("GET", browserOrigin+"/elsewhere", nil)); w.Code != 404 {
		t.Fatal("unknown path", w.Code)
	}
	put := httptest.NewRequest("PUT", browserOrigin+"/auth/login", nil)
	put.Header.Set("Origin", browserOrigin)
	if w := serve(h, put); w.Code != 404 {
		t.Fatal("login with PUT", w.Code)
	}
}

func TestGetLogoutRequiresSameOriginProvenance(t *testing.T) {
	h := flowHandler(t, nil)
	for name, tc := range map[string]struct {
		headers map[string][]string
		ok      bool
	}{
		"same-origin fetch":  {map[string][]string{"Sec-Fetch-Site": {"same-origin"}}, true},
		"typed address":      {map[string][]string{"Sec-Fetch-Site": {"none"}}, true},
		"cross-site fetch":   {map[string][]string{"Sec-Fetch-Site": {"cross-site"}, "Origin": {browserOrigin}}, false},
		"same Origin":        {map[string][]string{"Origin": {browserOrigin}}, true},
		"other Origin":       {map[string][]string{"Origin": {"https://evil.example"}}, false},
		"same Referer":       {map[string][]string{"Referer": {browserOrigin + "/account?tab=1"}}, true},
		"other Referer":      {map[string][]string{"Referer": {"https://evil.example/"}}, false},
		"Referer with user":  {map[string][]string{"Referer": {"https://u@app.example/"}}, false},
		"two Referers":       {map[string][]string{"Referer": {browserOrigin + "/", browserOrigin + "/"}}, false},
		"no provenance":      {nil, false},
		"two fetch-site":     {map[string][]string{"Sec-Fetch-Site": {"same-origin", "same-origin"}}, false},
		"unparsable Referer": {map[string][]string{"Referer": {"https://%zz/"}}, false},
	} {
		r := httptest.NewRequest("GET", browserOrigin+"/auth/logout", nil)
		for k, v := range tc.headers {
			r.Header[k] = v
		}
		w := serve(h, r)
		if refused := w.Code == 403; refused == tc.ok {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}
