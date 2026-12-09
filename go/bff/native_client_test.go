package bff_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func TestNewClientRefusesUntrustedOptions(t *testing.T) {
	for name, o := range map[string]bff.ClientOptions{
		"http origin":      {Origin: "http://app.example"},
		"origin with path": {Origin: "https://app.example/x"},
		"no host":          {Origin: "https://"},
		"bad paths":        {Origin: "https://app.example", Paths: bff.Paths{Login: "/a", Session: "/a"}},
		"bad CSRF header":  {Origin: "https://app.example", CSRF: bff.CSRFOptions{Header: "Origin"}},
	} {
		if _, err := bff.NewClient(o); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func sessionClient(t *testing.T, status int, body string) (*bff.Client, *[]oauth2.ClientEvent) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	var mu sync.Mutex
	events := &[]oauth2.ClientEvent{}
	c, err := bff.NewClient(bff.ClientOptions{Origin: server.URL, HTTPClient: server.Client(), OnEvent: func(_ context.Context, e oauth2.ClientEvent) {
		mu.Lock()
		*events = append(*events, e)
		mu.Unlock()
		panic("observer failure must not escape")
	}})
	if err != nil {
		t.Fatal(err)
	}
	return c, events
}

func TestClientSessionRefusesMalformedState(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"server error":        {500, ""},
		"oversized":           {200, `{"isAuthenticated":false,"x":"` + strings.Repeat("a", 64<<10) + `"}`},
		"not JSON":            {200, "nope"},
		"status not boolean":  {200, `{"isAuthenticated":"yes"}`},
		"user not an object":  {200, `{"isAuthenticated":true,"user":7}`},
		"logout off-origin":   {200, `{"isAuthenticated":true,"logoutUrl":"https://evil.example/logout"}`},
		"expiry not a number": {200, `{"isAuthenticated":true,"sessionExpiresIn":"soon"}`},
	} {
		c, events := sessionClient(t, tc.status, tc.body)
		if _, err := c.GetSession(t.Context()); err == nil {
			t.Error(name, "accepted")
		}
		if len(*events) != 1 || (*events)[0].Kind != oauth2.ClientFailed {
			t.Error(name, "events", *events)
		}
	}
	c, _ := sessionClient(t, 200, `{"isAuthenticated":false}`)
	if s, err := c.GetUser(t.Context()); s != nil || err != nil {
		t.Fatal("signed out", s, err)
	}
}

func TestClientDoStaysOnItsOrigin(t *testing.T) {
	var gotOrigin, gotCSRF string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigin, gotCSRF = r.Header.Get("Origin"), r.Header.Get("X-CSRF")
		w.WriteHeader(401)
	}))
	defer server.Close()
	var events []oauth2.ClientEvent
	c, err := bff.NewClient(bff.ClientOptions{Origin: server.URL, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Subscribe(func(e oauth2.ClientEvent) { events = append(events, e) })()
	for name, r := range map[string]*http.Request{
		"nil":          nil,
		"other origin": httptest.NewRequest("GET", "https://evil.example/", nil),
		"fragment":     httptest.NewRequest("GET", server.URL+"/#x", nil),
	} {
		if _, err := c.Do(t.Context(), r); err == nil {
			t.Error(name, "sent")
		}
	}
	other := httptest.NewRequest("POST", server.URL+"/api", nil)
	other.Host = "evil.example"
	if _, err := c.Do(t.Context(), other); err == nil {
		t.Error("request with another Host header sent")
	}
	r, _ := http.NewRequest("POST", server.URL+"/api", nil)
	r.Header = nil
	res, err := c.Do(t.Context(), r)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if gotOrigin != server.URL || gotCSRF != "1" || len(events) != 1 || events[0].Kind != oauth2.ClientLoggedOut {
		t.Fatal(gotOrigin, gotCSRF, events)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.BeginLogin(ctx, "/"); !errors.Is(err, context.Canceled) {
		t.Error("login after cancel", err)
	}
	if _, err := c.BeginLogout(ctx, "/"); !errors.Is(err, context.Canceled) {
		t.Error("logout after cancel", err)
	}
	if _, err := c.RenewSession(ctx); err == nil {
		t.Error("session after cancel")
	}
}
