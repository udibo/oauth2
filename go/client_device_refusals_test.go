package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDeviceAuthorizationRefusesUnsafeResponses(t *testing.T) {
	var answer atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(answer.Load().(string)))
	}))
	defer srv.Close()
	clock := func() time.Time { return time.Unix(1000, 0) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: srv.URL, ClientID: "tv", Clock: clock, HTTPClient: srv.Client(), DeviceAuthorizationEndpoint: srv.URL + "/device", TokenEndpoint: srv.URL + "/token", IDTokenKeys: &oauth2.IDTokenKeySet{URL: srv.URL + "/jwks"}})
	if err != nil {
		t.Fatal(err)
	}
	good := `"device_code":"d","user_code":"U","verification_uri":"https://issuer.example/device","expires_in":600`
	for name, body := range map[string]string{
		"no expiry":              `{"device_code":"d","user_code":"U","verification_uri":"https://issuer.example/device"}`,
		"http verification URI":  `{"device_code":"d","user_code":"U","verification_uri":"http://issuer.example/device","expires_in":600}`,
		"zero interval":          `{` + good + `,"interval":0}`,
		"http complete URI":      `{` + good + `,"verification_uri_complete":"http://issuer.example/device?u=U"}`,
		"error beside the grant": `{` + good + `,"error":"slow_down"}`,
		"not JSON":               `nope`,
	} {
		answer.Store(body)
		if _, err := c.StartDeviceAuthorization(t.Context(), oauth2.Scope{}); err == nil {
			t.Error(name, "accepted")
		}
	}
	answer.Store(`{` + good + `,"interval":7,"verification_uri_complete":"https://issuer.example/device?u=U"}`)
	g, err := c.StartDeviceAuthorization(t.Context(), oauth2.Scope{})
	if err != nil || g.Interval != 7*time.Second || g.VerificationURIComplete == "" || !g.ExpiresAt.Equal(clock().Add(10*time.Minute)) {
		t.Fatal(g, err)
	}
}

func TestPollDeviceTokenStopsOnRefusalsAndCancellation(t *testing.T) {
	var answers atomic.Value
	var polls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		list := answers.Load().([]string)
		n := int(polls.Add(1)) - 1
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":"` + list[min(n, len(list)-1)] + `"}`))
	}))
	defer srv.Close()
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: srv.URL + "/token", ClientID: "tv", Clock: clock, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.PollDeviceToken(t.Context(), "", oauth2.PollDeviceTokenOptions{}); err == nil {
		t.Error("empty code accepted")
	}
	if _, err := c.PollDeviceToken(t.Context(), "d", oauth2.PollDeviceTokenOptions{Interval: -1}); err == nil {
		t.Error("negative interval accepted")
	}
	var waits []time.Duration
	wait := func(_ context.Context, d time.Duration) error { waits = append(waits, d); now = now.Add(d); return nil }
	answers.Store([]string{"authorization_pending", "slow_down", "access_denied"})
	_, err = c.PollDeviceToken(t.Context(), "d", oauth2.PollDeviceTokenOptions{Wait: wait})
	var refusal *oauth2.Error
	if !errors.As(err, &refusal) || refusal.Code() != "access_denied" || len(waits) != 2 || waits[0] != 5*time.Second || waits[1] != 10*time.Second {
		t.Fatal("pending, slow_down, denied", err, waits)
	}
	polls.Store(0)
	waits = nil
	answers.Store([]string{"authorization_pending"})
	_, err = c.PollDeviceToken(t.Context(), "d", oauth2.PollDeviceTokenOptions{Interval: time.Second, ExpiresAt: now.Add(1500 * time.Millisecond), Wait: wait})
	if !errors.As(err, &refusal) || refusal.Code() != "invalid_grant" || len(waits) != 2 || waits[1] != 500*time.Millisecond {
		t.Fatal("expiry", err, waits)
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, err = c.PollDeviceToken(ctx, "d", oauth2.PollDeviceTokenOptions{Wait: func(context.Context, time.Duration) error { cancel(); return context.Canceled }})
	if !errors.Is(err, context.Canceled) {
		t.Fatal("wait cancelled", err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	if _, err := c.PollDeviceToken(ctx, "d", oauth2.PollDeviceTokenOptions{Interval: time.Hour}); !errors.Is(err, context.Canceled) {
		t.Fatal("default wait ignores cancellation", err)
	}
}

func TestClientEventsRefuseANilListener(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("nil listener accepted")
		}
	}()
	var events oauth2.ClientEvents
	events.Subscribe(nil)
}
