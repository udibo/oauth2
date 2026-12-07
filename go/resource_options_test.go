package oauth2_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestResourceFormAndRequestOptions(t *testing.T) {
	now := time.Unix(200, 0)
	exp := now
	reader := routeReader(func(_ context.Context, key string) (*oauth2.Token, error) {
		if key != "abc" {
			return nil, nil
		}
		return &oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: registeredClient("client")}, ExpiresAt: &exp}}, nil
	})
	o := oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Tokens: reader}, Clock: func() time.Time { return now }, ClockSkew: time.Second, Realm: `a"b`, MaxTokenBodyBytes: 32, ErrorFormat: oauth2.ProblemDetailsFormat}
	var routeBody string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		routeBody = string(b)
		if _, ok := oauth2.RequestToken(r.Context()); !ok {
			t.Fatal("missing route token")
		}
		w.WriteHeader(204)
	})
	h, err := oauth2.NewResourceHandler(o, next)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, ctype, body, auth string
		want                      int
	}{
		{"POST", "application/x-www-form-urlencoded; charset=utf-8", "a=b&access_token=abc", "", 204},
		{"POST", "application/x-www-form-urlencoded", "access_token=abc&access_token=x", "", 401},
		{"POST", "application/x-www-form-urlencoded", "access_token=abc&x=" + strings.Repeat("a", 32), "", 401},
		{"POST", "application/json", "access_token=abc", "", 401},
		{"GET", "application/x-www-form-urlencoded", "access_token=abc", "", 401},
		{"POST", "application/x-www-form-urlencoded", "access_token=abc", "malformed", 401},
		{"POST", "text/plain", "route input", "Bearer abc", 204},
	} {
		r := httptest.NewRequest(tc.method, "https://app.example/path", strings.NewReader(tc.body))
		r.ContentLength = -1
		r.Header.Set("Content-Type", tc.ctype)
		if tc.auth != "" {
			r.Header.Set("Authorization", tc.auth)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want || tc.want == 204 && routeBody != tc.body || tc.want == 401 && (!strings.Contains(w.Header().Get("WWW-Authenticate"), `realm="a\"b"`) || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/problem+json")) {
			t.Errorf("request %q: status %d, headers %v", tc.body, w.Code, w.Header())
		}
	}
	now = now.Add(time.Second)
	r := httptest.NewRequest("GET", "https://app.example/path", nil)
	r.Header.Set("Authorization", "Bearer abc")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("accepted expiry boundary")
	}
	o.Services = nil
	count := 0
	o.Resolve = func(ctx context.Context, r *http.Request) (oauth2.ResourceContext, error) {
		count++
		if ctx != r.Context() {
			t.Fatal("request context lost")
		}
		return oauth2.ResourceContext{}, errors.New("private storage information")
	}
	h, err = oauth2.NewResourceHandler(o, next)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if count != 1 || w.Code != 500 || strings.Contains(w.Body.String(), "private") {
		t.Fatal("unsafe resolution failure")
	}
	o.Realm = "invalid\n"
	if _, err := oauth2.NewResourceHandler(o, next); err == nil {
		t.Fatal("unsafe challenge accepted")
	}
}

func TestResourceAuthenticateWithPublicTarget(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	key, err := oauth2.NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	token := &oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: registeredClient("client")}, Confirmation: &oauth2.Confirmation{Thumbprint: key.Thumbprint()}}, AccessToken: oauth2.MustSecret("abc")}
	reader := routeReader(func(context.Context, string) (*oauth2.Token, error) { return token, nil })
	const public = "https://resource.example/public"
	target := public
	server, err := oauth2.NewResourceServer(oauth2.ResourceServerOptions{Clock: clock, Services: &oauth2.ResourceContext{Tokens: reader}, Replay: oauth2.NewMemoryDPoPReplayStore(clock), DPoPURL: func(context.Context, *http.Request, oauth2.ResourceContext) (string, error) { return target, nil }})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "http://internal/private", nil)
	r.Header.Set("Authorization", "DPoP abc")
	for _, tc := range []struct {
		target string
		status int
	}{{public, 200}, {public + "/other", 401}, {"", 500}} {
		target = tc.target
		proof, err := key.Proof(clock, r.Method, public, "abc", "")
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("DPoP", proof)
		got, err := server.Authenticate(t.Context(), r)
		if tc.status == 200 {
			if err != nil || got != token {
				t.Fatal("trusted public target refused", err)
			}
			continue
		}
		var refusal *oauth2.Error
		if got != nil || !errors.As(err, &refusal) || refusal.StatusCode() != tc.status {
			t.Fatal("unexpected target decision", tc, err)
		}
		w := httptest.NewRecorder()
		if err := refusal.Write(w, oauth2.ProblemDetailsFormat); err != nil {
			t.Fatal(err)
		}
		if tc.status == 401 && !strings.Contains(w.Header().Get("WWW-Authenticate"), "DPoP") {
			t.Fatal("missing DPoP challenge")
		}
	}
}
