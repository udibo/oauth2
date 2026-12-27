package bff_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/bff/bfftest"
)

func TestBrowserSessionFixtures(t *testing.T) {
	now := func() time.Time { return time.Unix(123, 0) }
	client := localClient("app")
	tokens, err := oauth2.NewMemoryTokenStore(now, oauth2.ModelLookup{Client: func(context.Context, string) (oauth2.Client, error) { return client, nil }, User: func(context.Context, string) (oauth2.User, error) { return nil, nil }})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"memory", "encrypted"} {
		t.Run(mode, func(t *testing.T) {
			o := bff.Options{Client: &oauth2.DirectClient{}, Clock: now, Origin: "https://app.example"}
			if mode == "encrypted" {
				keys, err := bff.NewCookieKeys([][]byte{[]byte("a sufficiently long secret for the cookie fixture")}, "fixture", now)
				if err != nil {
					t.Fatal(err)
				}
				o.EncryptedCookies = &bff.EncryptedCookieOptions{Keys: keys, Uses: bff.NewMemoryCookieUses(now)}
			} else {
				o.Sessions, err = bff.NewMemorySessionStore(now, time.Hour)
				if err != nil {
					t.Fatal(err)
				}
			}
			h, err := bff.New(o)
			if err != nil {
				t.Fatal(err)
			}
			f := bfftest.TestSessions{Handler: h}
			if _, err := f.Read(t.Context(), nil); err == nil {
				t.Fatal("nil cookie accepted")
			}
			if _, err := f.CreateAuthenticated(t.Context(), bfftest.AuthenticatedSessionOptions{}); err == nil {
				t.Fatal("missing token store accepted")
			}
			ctx := t.Context()
			cookie, err := f.CreateAuthenticated(ctx, bfftest.AuthenticatedSessionOptions{Tokens: tokens, Subject: oauth2.GrantSubject{Client: client}, Claims: map[string]json.RawMessage{"name": json.RawMessage(`"Ada"`)}})
			if err != nil {
				t.Fatal(err)
			}
			s, err := f.Read(ctx, cookie)
			if err != nil || s == nil {
				t.Fatal(err)
			}
			token, err := tokens.GetToken(ctx, s.Tokens.AccessToken.Expose())
			if err != nil || token == nil || token.Client.ClientID() != "app" || !token.ExpiresAt.Equal(now().Add(time.Hour)) {
				t.Fatal("saved token", err)
			}
			check := func(cookie *http.Cookie, seconds int) {
				t.Helper()
				req := httptest.NewRequest("GET", "https://app.example/auth/session", nil)
				req.AddCookie(cookie)
				req.Header.Set("x-csrf", "1")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				var body struct {
					IsAuthenticated  bool
					User             struct{ Name string }
					SessionExpiresIn int
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || !body.IsAuthenticated || body.User.Name != "Ada" || body.SessionExpiresIn != seconds {
					t.Fatal("session endpoint", w.Code, body, err)
				}
			}
			check(cookie, 3600)
			next, err := f.ForceTokenExpiry(ctx, cookie, time.Time{})
			if err != nil {
				t.Fatal(err)
			}
			if (cookie.Value != next.Value) != (mode == "encrypted") {
				t.Fatal("replacement cookie")
			}
			if mode == "encrypted" {
				if old, err := f.Read(ctx, cookie); err != nil || old != nil {
					t.Fatal("spent session", err)
				}
			}
			check(next, 0)
			if _, err := f.ForceTokenExpiry(ctx, &http.Cookie{Name: "other", Value: next.Value}, now()); err == nil {
				t.Fatal("accepted another cookie name")
			}
		})
	}
}
