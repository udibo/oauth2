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
