package oauth2_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDirectDeviceAuthorization(t *testing.T) {
	now := time.Unix(10000, 0)
	var polls atomic.Int32
	var terminal atomic.Bool
	var startBody atomic.Value
	startBody.Store(`{"device_code":"code","user_code":"CODE","verification_uri":"https://issuer.example/device","verification_uri_complete":"https://issuer.example/device?user_code=CODE","expires_in":60}`)
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.PostFormValue("client_id") != "device" || r.PostFormValue("scope") != "profile" {
			t.Error("device request")
		}
		fmt.Fprint(w, startBody.Load().(string))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("grant_type") != string(oauth2.DeviceCodeGrantType) || r.PostFormValue("device_code") != "code" || r.PostFormValue("client_id") != "device" {
			t.Error("wrong poll")
		}
		count := polls.Add(1)
		if terminal.Load() {
			w.WriteHeader(400)
			fmt.Fprint(w, `{"error":"access_denied"}`)
			return
		}
		var code string
		switch count {
		case 1, 3:
			code = "authorization_pending"
		case 2:
			code = "slow_down"
		}
		if code != "" {
			w.WriteHeader(400)
			fmt.Fprintf(w, `{"error":%q}`, code)
			return
		}
		fmt.Fprint(w, `{"access_token":"granted","token_type":"Bearer"}`)
	})
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: server.URL, IDTokenKeys: &oauth2.IDTokenKeySet{URL: server.URL + "/jwks"}, TokenEndpoint: server.URL + "/token", DeviceAuthorizationEndpoint: server.URL + "/device", ClientID: "device", Clock: func() time.Time { return now }, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := oauth2.NewScope("profile")
	if err != nil {
		t.Fatal(err)
	}
	start, err := c.StartDeviceAuthorization(t.Context(), scope)
	if err != nil || start.Interval != 5*time.Second || start.DeviceCode != "code" || start.UserCode != "CODE" || !start.ExpiresAt.Equal(now.Add(time.Minute)) {
		t.Fatal(start, err)
	}
	var waits []time.Duration
	opts := oauth2.PollDeviceTokenOptions{ExpiresAt: start.ExpiresAt, Interval: start.Interval, Wait: func(_ context.Context, d time.Duration) error { waits = append(waits, d); now = now.Add(d); return nil }}
	token, err := c.PollDeviceToken(t.Context(), start.DeviceCode, opts)
	if err != nil || token.AccessToken.Expose() != "granted" || !slices.Equal(waits, []time.Duration{5 * time.Second, 10 * time.Second, 10 * time.Second}) {
		t.Fatal(waits, err)
	}
	polls.Store(0)
	waits = nil
	opts.ExpiresAt = now.Add(time.Second)
	_, err = c.PollDeviceToken(t.Context(), "code", opts)
	var failure *oauth2.Error
	if !errors.As(err, &failure) || failure.Code() != "invalid_grant" || polls.Load() != 1 || !slices.Equal(waits, []time.Duration{time.Second}) {
		t.Fatal("poll across expiry", waits, err)
	}
	opts.ExpiresAt = time.Time{}
	terminal.Store(true)
	_, err = c.PollDeviceToken(t.Context(), "code", opts)
	if !errors.As(err, &failure) || failure.Code() != "access_denied" || polls.Load() != 2 {
		t.Fatal("terminal refusal", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := c.PollDeviceToken(ctx, "code", opts); !errors.Is(err, context.Canceled) || polls.Load() != 2 {
		t.Fatal("cancellation", err)
	}
	for _, bad := range []string{`{"device_code":"code"}`, `{"device_code":"x","user_code":"y","verification_uri":"http://example.org","expires_in":10}`, `{"device_code":"x","user_code":"y","verification_uri":"https://example.org","expires_in":9223372036854775807}`, `{"device_code":"x","user_code":"y","verification_uri":"https://example.org","expires_in":90,"interval":0}`} {
		startBody.Store(bad)
		if _, err := c.StartDeviceAuthorization(t.Context(), scope); err == nil {
			t.Fatal("accepted invalid device response")
		}
	}
}

func TestDevicePollingWithoutAnExpiryGivesUpAfterThirtyMinutes(t *testing.T) {
	now := time.Unix(10000, 0)
	started := now
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":"authorization_pending"}`)
	}))
	defer server.Close()
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: server.URL, ClientID: "device", Clock: func() time.Time { return now }, HTTPClient: server.Client()})
	if err != nil {
		t.Fatal(err)
	}
	opts := oauth2.PollDeviceTokenOptions{Interval: time.Minute, Wait: func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil }}
	_, err = c.PollDeviceToken(t.Context(), "code", opts)
	var failure *oauth2.Error
	if !errors.As(err, &failure) || failure.Code() != "invalid_grant" || !now.Equal(started.Add(30*time.Minute)) {
		t.Fatal(now.Sub(started), err)
	}
}
