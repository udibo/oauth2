package passkey_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/identity/passkey"
)

func limitedHandler(t *testing.T) http.Handler {
	t.Helper()
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	store, err := passkey.NewMemoryStore(clock)
	if err != nil {
		t.Fatal(err)
	}
	limiter := &identity.RateLimiter{Store: identity.NewMemoryRateLimitStore(), Clock: clock, Limit: 2, Window: time.Minute}
	s, err := passkey.New(passkey.Options{RPID: rp, Name: "Example", Origins: []string{origin}, Store: store, Challenges: store, Clock: clock, Limiter: limiter})
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.Handler(passkey.HandlerOptions{
		AnonymousRateKey: func(*http.Request) string { return "203.0.113.7" },
		Session: func(context.Context, *http.Request, bool) (passkey.BrowserSession, error) {
			return passkey.BrowserSession{Binding: "browser"}, nil
		},
		Authenticated: func(http.ResponseWriter, *http.Request, passkey.Verification) { t.Fatal("unexpected sign-in") },
	})
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func post(h http.Handler, path string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", path, bytes.NewReader(raw))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func assertLimited(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" || !bytes.Contains(w.Body.Bytes(), []byte(`"rate_limited"`)) {
		t.Fatalf("got %d %q %s, want 429 with Retry-After", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
}

func TestHandlerLimitsAnonymousStartsWith429(t *testing.T) {
	h := limitedHandler(t)
	for i := range 2 {
		if w := post(h, "/authenticate/start", map[string]any{}); w.Code != 200 {
			t.Fatalf("start %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	assertLimited(t, post(h, "/authenticate/start", map[string]any{}))
}

func TestHandlerLimitsFailedAnonymousAssertionsWith429(t *testing.T) {
	h := limitedHandler(t)
	start := post(h, "/authenticate/start", map[string]any{})
	var ceremony struct {
		ID string `json:"ceremonyId"`
	}
	if err := json.Unmarshal(start.Body.Bytes(), &ceremony); err != nil || ceremony.ID == "" {
		t.Fatalf("start: %d %s", start.Code, start.Body)
	}
	bad := map[string]any{"ceremonyId": ceremony.ID, "response": map[string]any{"id": "AAAA"}}
	for i := range 2 {
		if w := post(h, "/authenticate/finish", bad); w.Code != 400 {
			t.Fatalf("finish %d: %d %s", i+1, w.Code, w.Body)
		}
	}
	assertLimited(t, post(h, "/authenticate/finish", bad))
}

func TestHandlerRefusesAHostEndingInADotBeforeItsHooks(t *testing.T) {
	clock := func() time.Time { return time.Unix(1_800_000_000, 0) }
	store, err := passkey.NewMemoryStore(clock)
	if err != nil {
		t.Fatal(err)
	}
	s, err := passkey.New(passkey.Options{RPID: rp, Name: "Example", Origins: []string{origin}, Store: store, Challenges: store, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	sessions := 0
	h, err := s.Handler(passkey.HandlerOptions{
		Session: func(context.Context, *http.Request, bool) (passkey.BrowserSession, error) {
			sessions++
			return passkey.BrowserSession{Binding: "browser"}, nil
		},
		Authenticated: func(http.ResponseWriter, *http.Request, passkey.Verification) { t.Fatal("unexpected sign-in") },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"app.example.", "app.example.:8443"} {
		dotted := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { r.Host = host; h.ServeHTTP(w, r) })
		if w := post(dotted, "/authenticate/start", map[string]any{}); w.Code != 400 || sessions != 0 {
			t.Errorf("%q: %d %s after %d session lookups", host, w.Code, w.Body, sessions)
		}
	}
	if w := post(h, "/authenticate/start", map[string]any{}); w.Code != 200 || sessions != 1 {
		t.Errorf("an ordinary host: %d %s after %d session lookups", w.Code, w.Body, sessions)
	}
}

func TestMemoryStoreRefusesCeremoniesPastItsCap(t *testing.T) {
	store, err := passkey.NewMemoryStore(func() time.Time { return time.Unix(1_800_000_000, 0) })
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Unix(1_800_000_300, 0)
	var refused error
	for i := 0; i <= 10000 && refused == nil; i++ {
		refused = store.Put(t.Context(), string(rune('a'+i%26))+time.Duration(i).String(), passkey.Challenge{Value: "c", ExpiresAt: expires})
	}
	if refused == nil {
		t.Fatal("stored more than 10,000 pending ceremonies")
	}
}
