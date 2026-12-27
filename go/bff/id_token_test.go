package bff_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/bff/bfftest"
)

func TestCallbackRejectsInvalidIDTokenBeforeResolvingUser(t *testing.T) {
	const browser = "https://app.example"
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		payload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://wrong.example","aud":"app","exp":1001}`))
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "access", "id_token": "e30." + payload + ".c2ln"})
	})
	clock := func() time.Time { return time.Unix(1000, 0) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", Clock: clock, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := bff.New(bff.Options{Origin: browser, Client: c, Clock: clock, Sessions: store, ResolveUser: func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error) {
		t.Error("resolver ran for an invalid ID token")
		return nil, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest("GET", browser+"/auth/login", nil))
	auth, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 302 || auth.Query().Get("state") == "" {
		t.Fatal("failed to start login", err, login.Code)
	}
	reply := httptest.NewRequest("GET", browser+"/auth/callback?code=code&state="+auth.Query().Get("state"), nil)
	for _, cookie := range login.Result().Cookies() {
		reply.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, reply)
	if w.Code != 400 || w.Header().Get("Location") != "" {
		t.Fatal("invalid token completed login", w.Code)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == "__Host-oauth2_session" && cookie.Value != "" {
			t.Fatal("issued authenticated session")
		}
	}
}

func TestSharedLoginKeepsTheApplicationsCookie(t *testing.T) {
	const origin = "https://app.example"
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "updated", "token_type": "Bearer"})
	})
	clock := func() time.Time { return time.Unix(1000, 0) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, AuthorizationEndpoint: srv.URL + "/authorize", IDTokenKeys: &oauth2.IDTokenKeySet{URL: srv.URL + "/jwks"}, TokenEndpoint: srv.URL + "/token", ClientID: "app", Clock: clock, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	subject := "user"
	h, err := bff.New(bff.Options{Origin: origin, Client: c, Clock: clock, SharedSessions: store, Cookie: bff.BrowserCookieOptions{Name: "application_session"}, ResolveUser: func(context.Context, *oauth2.ClientToken) (map[string]json.RawMessage, error) {
		raw, _ := json.Marshal(subject)
		return map[string]json.RawMessage{"sub": raw}, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	fixture := bfftest.TestSessions{Handler: h}
	cookie, err := fixture.Create(t.Context(), bff.Session{User: map[string]json.RawMessage{"sub": json.RawMessage(`"user"`)}})
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"user", "different"} {
		subject = sub
		r := httptest.NewRequest("GET", origin+"/auth/login", nil)
		r.AddCookie(cookie)
		start := httptest.NewRecorder()
		h.ServeHTTP(start, r)
		u, err := url.Parse(start.Header().Get("Location"))
		if err != nil || u.Query().Get("state") == "" {
			t.Fatal("missing login state", err, start.Code)
		}
		q := url.Values{"state": {u.Query().Get("state")}, "iss": {srv.URL}, "code": {"issued"}}
		r = httptest.NewRequest("GET", origin+"/auth/callback?"+q.Encode(), nil)
		r.AddCookie(cookie)
		for _, v := range start.Result().Cookies() {
			r.AddCookie(v)
		}
		end := httptest.NewRecorder()
		h.ServeHTTP(end, r)
		if (end.Code == 302) != (sub == "user") {
			t.Fatal("incorrect callback decision", sub, end.Code)
		}
		for _, v := range end.Result().Cookies() {
			if v.Name == cookie.Name {
				t.Fatal("callback restamped host cookie")
			}
		}
		after, err := store.Read(t.Context(), cookie.Value)
		if err != nil || after == nil || after.Tokens.AccessToken.Expose() != "updated" || string(after.User["sub"]) != `"user"` {
			t.Fatal("incorrect shared session", err)
		}
	}
}
