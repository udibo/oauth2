package bff_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func TestClientNavigationAndSignedOutSessions(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
	defer srv.Close()
	var events []oauth2.ClientEvent
	c, err := bff.NewClient(bff.ClientOptions{Origin: srv.URL, HTTPClient: srv.Client(), OnEvent: func(_ context.Context, e oauth2.ClientEvent) { events = append(events, e) }})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	if s, err := c.RenewSession(ctx); err != nil || s.IsAuthenticated {
		t.Error("401 session probe", s, err)
	}
	login, err := c.BeginLogin(ctx, "/inbox")
	if err != nil || !strings.Contains(login, "return_to=%2Finbox") {
		t.Error(login, err)
	}
	logout, err := c.BeginLogout(ctx, "/bye")
	if err != nil || !strings.Contains(logout, "return_to=%2Fbye") {
		t.Error(logout, err)
	}
	if len(events) != 1 || events[0].Kind != oauth2.ClientLoggedOut {
		t.Error(events)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := c.BeginLogin(canceled, "/inbox"); err == nil {
		t.Error("login after cancel")
	}
	if _, err := c.BeginLogout(canceled, "/inbox"); err == nil {
		t.Error("logout after cancel")
	}
}

func TestMemorySessionStoreRefusesAnIncompleteLogoutTarget(t *testing.T) {
	s, err := bff.NewMemorySessionStore(func() time.Time { return time.Unix(1000, 0) }, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]bff.LogoutBinding{
		"no issuer":  {ClientID: "bff", LogoutSubject: oauth2.LogoutSubject{Subject: "u1"}},
		"no client":  {Issuer: "https://issuer.example", LogoutSubject: oauth2.LogoutSubject{Subject: "u1"}},
		"no subject": {Issuer: "https://issuer.example", ClientID: "bff"},
	} {
		if err := s.DestroyByLogout(t.Context(), b); err == nil {
			t.Error(name)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestClientJarRefusesCookiesForASharedSuffix(t *testing.T) {
	var sent string
	transport := roundTrip(func(r *http.Request) (*http.Response, error) {
		sent = r.Header.Get("Cookie")
		return &http.Response{StatusCode: 401, Body: http.NoBody, Request: r, Header: http.Header{
			"Set-Cookie": {"shared=1; Domain=appmedo.com; Path=/", "own=1; Path=/"},
		}}, nil
	})
	c, err := bff.NewClient(bff.ClientOptions{Origin: "https://app.appmedo.com", HTTPClient: &http.Client{Transport: transport}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.RenewSession(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if sent != "own=1" {
		t.Errorf("sent %q", sent)
	}
}
