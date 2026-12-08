package identity_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestIdentityLookups(t *testing.T) {
	ctx := t.Context()
	lookups := identity.IdentifierLookups[string]{identity.EmailIdentifier: func(_ context.Context, s string) (string, bool, error) { return s, true, nil }}
	for s, want := range map[string]identity.IdentifierKind{"User@EXAMPLE": identity.EmailIdentifier, "+1 (123) 456-7890": identity.PhoneIdentifier, "1\u20032.34567": identity.PhoneIdentifier, "+123456": identity.UsernameIdentifier, "a1234567": identity.UsernameIdentifier, "１２３４５６７": identity.UsernameIdentifier, "1234+567": identity.UsernameIdentifier} {
		if got := identity.ClassifyIdentifier(s); got != want {
			t.Error(s, got, want)
		}
	}
	got, ok, err := lookups.Resolve(ctx, "\ufeff User@EXAMPLE\u3000")
	if err != nil || !ok || got != "User@EXAMPLE" {
		t.Fatal(got, ok, err)
	}
	if _, ok, err := lookups.Resolve(ctx, "user"); ok || err != nil {
		t.Fatal(ok, err)
	}
	now := time.Unix(100, 0)
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{{now.Add(-time.Minute), true}, {now.Add(-time.Minute - time.Nanosecond), false}, {now.Add(time.Second), true}, {now.Add(time.Minute + time.Nanosecond), false}, {time.Time{}, false}} {
		if got := identity.RecentlyAuthenticated(tc.at, time.Minute, now); got != tc.want {
			t.Fatal(tc, got)
		}
	}
	if !identity.RecentlyAuthenticated(now.Add(time.Minute), time.Hour, now) || identity.RecentlyAuthenticated(now.Add(2*time.Minute), time.Hour, now) {
		t.Fatal("a future time stays fresh for more than a minute of skew")
	}
}

func TestCaptchaDecisions(t *testing.T) {
	ctx := t.Context()
	down := func(context.Context, string, identity.CaptchaContext) (identity.CaptchaResult, error) {
		return identity.CaptchaResult{}, errors.New("unavailable")
	}
	for _, tc := range []struct {
		o     identity.CaptchaOptions
		token string
		want  identity.CaptchaOutcome
	}{
		{identity.CaptchaOptions{}, "", identity.CaptchaOutcome{Allowed: true}},
		{identity.CaptchaOptions{Provider: down}, "", identity.CaptchaOutcome{Challenged: true}},
		{identity.CaptchaOptions{Provider: down}, "token", identity.CaptchaOutcome{Challenged: true, Degraded: true}},
		{identity.CaptchaOptions{Provider: down, AllowOnOutage: true}, "token", identity.CaptchaOutcome{Allowed: true, Challenged: true, Degraded: true}},
		{identity.CaptchaOptions{Provider: func(context.Context, string, identity.CaptchaContext) (identity.CaptchaResult, error) {
			return identity.CaptchaResult{}, nil
		}, AllowOnOutage: true}, "token", identity.CaptchaOutcome{Challenged: true}},
	} {
		got, err := identity.VerifyCaptcha(ctx, tc.token, identity.CaptchaContext{}, tc.o)
		if err != nil || got != tc.want {
			t.Fatal(got, tc.want, err)
		}
	}
}

func TestBreachedPasswordValidator(t *testing.T) {
	// SHA-1("password") is the standard range API documentation example.
	const suffix = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
	var response string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != "/range/5BAA6" || r.Header.Get("Add-Padding") != "true" {
			t.Error("unexpected range request", r.URL.RequestURI())
		}
		_, _ = w.Write([]byte(response))
	}))
	defer server.Close()
	for _, tc := range []struct {
		body                 string
		allow, issue, outage bool
	}{
		{suffix + ":3\r\n", false, true, false}, {suffix + ":2\n", false, false, false}, {suffix + ":0\n", false, false, false},
		{"invalid", false, true, true}, {"invalid", true, false, true}, {strings.Repeat("A", 256), false, true, true},
	} {
		response = tc.body
		unavailable := false
		check, err := identity.NewBreachedPasswordValidator(identity.BreachedPasswordOptions{Client: server.Client(), BaseURL: server.URL + "/range", Threshold: 3, MaxResponseBytes: 128, AllowOnOutage: tc.allow, Unavailable: func(_ context.Context, allow bool) {
			unavailable = true
			if allow != tc.allow {
				t.Error("wrong outage policy")
			}
		}})
		if err != nil {
			t.Fatal(err)
		}
		issue, err := check(t.Context(), "password")
		if err != nil || (issue != "") != tc.issue || unavailable != tc.outage {
			t.Fatal(tc, issue, err, unavailable)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := check(ctx, "password"); !errors.Is(err, context.Canceled) {
			t.Fatal("ignored cancellation", err)
		}
	}
}
