package bff_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/bff/bfftest"
)

type localClient string

func (c localClient) ClientID() string { return string(c) }

type localReader func(context.Context, string) (*oauth2.Token, error)

func (f localReader) GetToken(c context.Context, s string) (*oauth2.Token, error) { return f(c, s) }

func TestLocalResourceProtection(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	const origin = "https://app.example"
	for _, kind := range []string{"Bearer", "DPoP"} {
		t.Run(kind, func(t *testing.T) {
			var key *oauth2.DPoPKey
			if kind == "DPoP" {
				var e error
				key, e = oauth2.NewDPoPKey()
				if e != nil {
					t.Fatal(e)
				}
			}
			c, e := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock, DPoPKey: key})
			if e != nil {
				t.Fatal(e)
			}
			store, _ := bff.NewMemorySessionStore(clock, time.Hour)
			h, e := bff.New(bff.Options{Client: c, Origin: origin, Clock: clock, Sessions: store, CSRF: bff.CSRFOptions{Header: "X-Check", Value: "ok"}})
			if e != nil {
				t.Fatal(e)
			}
			cookie, e := (bfftest.TestSessions{Handler: h}).Create(t.Context(), bff.Session{Tokens: bff.TokenBundle{AccessToken: oauth2.MustSecret("session"), TokenType: kind}})
			if e != nil {
				t.Fatal(e)
			}
			reader := localReader(func(_ context.Context, access string) (*oauth2.Token, error) {
				if access != "session" && access != "explicit" {
					return nil, nil
				}
				token := &oauth2.Token{AccessToken: oauth2.MustSecret(access), AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: oauth2.GrantSubject{Client: localClient("client")}}}
				if access == "session" && key != nil {
					token.Confirmation = &oauth2.Confirmation{Thumbprint: key.Thumbprint()}
				}
				return token, nil
			})
			opts := oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Tokens: reader, Origin: origin}, Clock: clock}
			if key != nil {
				opts.Replay = oauth2.NewMemoryDPoPReplayStore(clock)
			}
			route, e := h.Protect(opts, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				tok, ok := oauth2.RequestToken(r.Context())
				if !ok || tok.Client.ClientID() != "client" {
					t.Fatal("missing verified subject")
				}
				if tok.AccessToken.Expose() == "session" && r.Header.Get("Authorization") != "" {
					t.Fatal("session credential in route headers")
				}
				body, e := io.ReadAll(r.Body)
				if e != nil || string(body) != "payload" {
					t.Fatal("application body", e)
				}
				w.WriteHeader(204)
			}))
			if e != nil {
				t.Fatal(e)
			}
			for _, tc := range []struct {
				method, host, auth, csrf, origin string
				cookie                           bool
				want                             int
			}{
				{"GET", origin, "", "", "", false, 401},
				{"GET", origin, "", "", "", true, 403},
				{"GET", origin, "", "ok", "", true, 204},
				{"POST", origin, "", "ok", "https://other.example", true, 403},
				{"POST", origin, "", "ok", origin, true, 204},
				{"GET", "https://other.example", "", "ok", "", true, 400},
				{"GET", origin, "Bearer bad", "", "", true, 401},
				{"GET", origin, "Bearer explicit", "", "", true, 204},
			} {
				req := httptest.NewRequest(tc.method, tc.host+"/api", strings.NewReader("payload"))
				if tc.cookie {
					req.AddCookie(cookie)
				}
				if tc.csrf != "" {
					req.Header.Set("X-Check", tc.csrf)
				}
				if tc.origin != "" {
					req.Header.Set("Origin", tc.origin)
				}
				if tc.auth != "" {
					req.Header.Set("Authorization", tc.auth)
				}
				w := httptest.NewRecorder()
				route.ServeHTTP(w, req)
				if tc.want == 403 && tc.csrf == "" && !strings.Contains(w.Body.String(), "Send the X-Check header. See https://www.udibo.com/docs/oauth2/go/guides/add-sign-in") {
					t.Fatal("missing CSRF header guidance")
				}
				if w.Code != tc.want {
					t.Fatal(tc, w.Code, w.Body.String())
				}
			}
		})
	}
}
