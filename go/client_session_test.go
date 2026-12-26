package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func sessionClient(t *testing.T, token http.HandlerFunc) (*oauth2.DirectClient, *http.ServeMux) {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token", "revocation_endpoint": srv.URL + "/revoke"})
	})
	mux.HandleFunc("/token", token)
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "app", AllowLoopbackHTTP: true, Clock: func() time.Time { return time.Unix(1000, 0) }})
	if err != nil {
		t.Fatal(err)
	}
	return c, mux
}
func sessionCallback(t *testing.T, s *oauth2.ClientSession) string {
	t.Helper()
	const redirect = "https://app.example/callback"
	target, err := s.Authorize(t.Context(), redirect, oauth2.Scope{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	return redirect + "?code=code&state=" + url.QueryEscape(u.Query().Get("state"))
}

func TestSessionEventBoundaries(t *testing.T) {
	var attempts atomic.Int32
	c, mux := sessionClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch attempts.Add(1) {
		case 1, 2:
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprint(attempts.Load()), "token_type": "Bearer", "refresh_token": "secret", "expires_in": 60})
		case 3:
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		default:
			w.WriteHeader(400)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		}
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	s, other := c.NewSession(), c.NewSession()
	other.Subscribe(func(oauth2.ClientEvent) { t.Fatal("event delivered across sessions") })
	var history []oauth2.ClientEventKind
	stop := s.Subscribe(func(e oauth2.ClientEvent) {
		history = append(history, e.Kind)
		if bundle := e.Tokens(); bundle != nil {
			if bundle.RefreshToken.Expose() != "" || !bundle.AccessToken.Equal(s.Token().AccessToken) {
				t.Error("invalid event snapshot")
			}
			*bundle.ExpiresAt = time.Time{}
		}
		if e.Kind == oauth2.ClientLoggedOut && (e.Reason != "invalid_grant" || s.Token() != nil) {
			t.Error("logout event preceded state change")
		}
		if e.Kind == oauth2.ClientFailed && e.Err == nil {
			t.Error("missing event error")
		}
	})
	raw := sessionCallback(t, s)
	token, err := s.Callback(t.Context(), raw)
	if err != nil {
		t.Fatal(err)
	}
	token.AccessToken = oauth2.MustSecret("changed")
	if s.Token().AccessToken.Expose() != "1" || s.Token().ExpiresAt.IsZero() || other.Token() != nil {
		t.Fatal("session aliased or shared a token")
	}
	if _, err = s.Refresh(t.Context(), oauth2.Scope{}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Refresh(t.Context(), oauth2.Scope{}); err == nil || s.Token().AccessToken.Expose() != "2" {
		t.Fatal("transient failure lost live token")
	}
	if _, err = s.Refresh(t.Context(), oauth2.Scope{}); err == nil || s.Token() != nil {
		t.Fatal("session survived invalid_grant")
	}
	stop()
	stop()
	if err = s.Logout(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(history, []oauth2.ClientEventKind{oauth2.ClientAuthenticated, oauth2.ClientTokenRefreshed, oauth2.ClientFailed, oauth2.ClientLoggedOut}) {
		t.Fatalf("event order %v", history)
	}
}

func TestSessionReentrantSubscriptions(t *testing.T) {
	c, _ := sessionClient(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"access","token_type":"Bearer"}`))
	})
	s := c.NewSession()
	var history []oauth2.ClientEventKind
	var stop func()
	stop = s.Subscribe(func(e oauth2.ClientEvent) {
		stop()
		if err := s.Logout(t.Context()); err != nil {
			t.Error(err)
		}
		panic("subscriber failed")
	})
	s.Subscribe(func(e oauth2.ClientEvent) { history = append(history, e.Kind) })
	if _, err := s.Callback(t.Context(), sessionCallback(t, s)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(history, []oauth2.ClientEventKind{oauth2.ClientAuthenticated, oauth2.ClientLoggedOut}) || s.Token() != nil {
		t.Fatalf("nested delivery %v", history)
	}
}

func TestSessionRefreshRotationAndCancellation(t *testing.T) {
	var counter int
	waiting, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	c, _ := sessionClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("grant_type") == "refresh_token" {
			if r.FormValue("refresh_token") != fmt.Sprint(counter) {
				t.Error("replayed a rotated refresh token")
			}
			if counter == 1 {
				close(waiting)
				<-release
			}
		}
		counter++
		_ = json.NewEncoder(w).Encode(map[string]string{"token_type": "Bearer", "access_token": "access", "refresh_token": fmt.Sprint(counter)})
	})
	defer unblock()
	s := c.NewSession()
	if _, err := s.Callback(t.Context(), sessionCallback(t, s)); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 2)
	refresh := func() { _, err := s.Refresh(t.Context(), oauth2.Scope{}); errs <- err }
	go refresh()
	<-waiting
	go refresh()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.Logout(ctx); err != context.Canceled {
		t.Fatalf("waiting logout: %v", err)
	}
	unblock()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if s.Token().RefreshToken.Expose() != "3" {
		t.Fatal("lost rotation")
	}
}

func TestDirectApplicationSession(t *testing.T) {
	c, mux := sessionClient(t, func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"access_token": "live", "token_type": "Bearer", "refresh_token": "refresh", "expires_in": 60})
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	const redirect = "https://app.example/callback"
	app, err := c.NewSession().ApplicationClient(oauth2.LoginOptions{RedirectURI: redirect}, "https://resource.example")
	if err != nil {
		t.Fatal(err)
	}
	var shared oauth2.ApplicationClient = app
	start, err := shared.BeginLogin(t.Context(), "/home")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(start)
	if err != nil {
		t.Fatal(err)
	}
	result, err := app.CallbackResult(t.Context(), redirect+"?code=code&returnTo=wrong&state="+url.QueryEscape(u.Query().Get("state")))
	if err != nil || result.ReturnTo != "/home" {
		t.Fatal("callback continuation", err)
	}
	state, err := shared.GetSession(t.Context())
	if err != nil || !state.IsAuthenticated || state.SessionExpiresIn == nil || *state.SessionExpiresIn != 60 || state.User != nil {
		t.Fatal(state, err)
	}
	req := httptest.NewRequest("GET", "https://wrong.example/path", nil)
	if res, err := shared.Do(t.Context(), req); err == nil || res != nil {
		t.Fatal("forwarded credentials to foreign resource")
	}
	if _, err := shared.BeginLogout(t.Context(), "https://wrong.example"); err == nil {
		t.Fatal("accepted unrelated continuation")
	}
	if _, err := shared.RenewSession(t.Context()); err != nil {
		t.Fatal(err)
	}
	exit, err := shared.BeginLogout(t.Context(), "/signed-out")
	if err != nil || exit != "https://app.example/signed-out" {
		t.Fatal(exit, err)
	}
	state, err = shared.GetSession(t.Context())
	if err != nil || state.IsAuthenticated {
		t.Fatal(state, err)
	}
}

func TestCustomPendingLifetime(t *testing.T) {
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	store, err := oauth2.NewMemoryAuthRequestStorage(clock, 5)
	if err != nil {
		t.Fatal(err)
	}
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", AuthorizationEndpoint: "https://issuer.example/auth", IDTokenKeys: &oauth2.IDTokenKeySet{URL: "https://issuer.example/jwks"}, ClientID: "app", Clock: clock, AuthRequestTTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	const redirect = "https://app.example/callback"
	start, err := c.AuthorizeStored(t.Context(), store, "browser", redirect, oauth2.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(start)
	now = now.Add(time.Minute)
	if _, err = c.CallbackStored(t.Context(), store, "browser", redirect, redirect+"?code=x&iss=https://issuer.example&state="+url.QueryEscape(u.Query().Get("state"))); !errors.Is(err, oauth2.ErrInvalidCallback) {
		t.Fatal("expired persisted login accepted", err)
	}
}

func TestLogoutWithoutRevocationEndpoint(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": server.URL, "authorization_endpoint": server.URL + "/authorize", "token_endpoint": server.URL + "/token"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access", "token_type": "Bearer", "refresh_token": "refresh", "expires_in": 60})
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: server.URL, ClientID: "app", AllowLoopbackHTTP: true, Clock: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	s := c.NewSession()
	if _, err := s.Callback(t.Context(), sessionCallback(t, s)); err != nil {
		t.Fatal(err)
	}
	if err := s.Logout(t.Context()); err != nil || s.Token() != nil {
		t.Fatalf("logout should clear credentials without revocation: %v", err)
	}
}
