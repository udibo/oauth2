package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestCallbackBindsRedirectAndClaimsOnce(t *testing.T) {
	var exchanges atomic.Int32
	var origin string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": origin, "authorization_endpoint": origin + "/authorize", "token_endpoint": origin + "/token", "authorization_response_iss_parameter_supported": true})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "x", "token_type": "Bearer"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	origin = srv.URL
	var millis atomic.Int64
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: origin, ClientID: "app", Clock: func() time.Time { return time.UnixMilli(millis.Load()) }, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	redirect := "https://client.example/callback?tenant=a"
	pending, err := client.Authorize(t.Context(), redirect, testScope(t, "read"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(pending.URL)
	state := parsed.Query().Get("state")
	callback := redirect + "&state=" + state + "&code=one&iss=" + url.QueryEscape(origin)
	for _, bad := range []string{strings.Replace(callback, "client.example", "other.example", 1), strings.Replace(callback, "tenant=a", "tenant=b", 1), callback + "&code=two", callback + "&state=" + state, callback + "#ignored", strings.Replace(callback, state, "bogus", 1)} {
		if _, err = pending.Callback(t.Context(), bad); err == nil {
			t.Fatal("accepted malformed callback")
		}
	}
	if exchanges.Load() != 0 {
		t.Fatal("invalid callback reached token endpoint")
	}
	copyOfRequest := *pending
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if _, err := copyOfRequest.Callback(t.Context(), callback); err == nil {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 || exchanges.Load() != 1 {
		t.Fatalf("%d successes, %d exchanges", wins.Load(), exchanges.Load())
	}
	if _, err := pending.Callback(t.Context(), callback); err == nil {
		t.Fatal("replayed copied request")
	}
	pending, err = client.Authorize(t.Context(), redirect, testScope(t, "read"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ = url.Parse(pending.URL)
	millis.Store((10 * time.Minute).Milliseconds())
	if _, err = pending.Callback(t.Context(), strings.Replace(callback, state, parsed.Query().Get("state"), 1)); err == nil || exchanges.Load() != 1 {
		t.Fatal("exchanged expired authorization request")
	}
}

func TestBearerResourceOrigin(t *testing.T) {
	var called atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called.Store(true) }))
	defer srv.Close()
	c := directFor(t, srv.URL)
	token := &oauth2.ClientToken{AccessToken: oauth2.MustSecret("token"), TokenType: "Bearer"}
	req, _ := http.NewRequestWithContext(context.Background(), "GET", srv.URL, nil)
	if _, err := c.DoBearer(t.Context(), req, "https://resource.example", token); err == nil {
		t.Fatal("sent token across origins")
	}
	req.Host = "other.example"
	if _, err := c.DoBearer(t.Context(), req, srv.URL, token); err == nil {
		t.Fatal("sent token with different Host")
	}
	if called.Load() || req.Header.Get("Authorization") != "" {
		t.Fatal("sent or attached credential on refusal")
	}
}
