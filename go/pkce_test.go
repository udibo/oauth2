package oauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestPKCERegistration(t *testing.T) {
	store, sub, now := memoryFixture(t)
	v := oauth2.NewVerifier()
	if !oauth2.VerifyCodeChallenge(v, oauth2.S256Challenge(v), "") || oauth2.VerifyCodeChallenge(v, v, "plain") || oauth2.VerifyCodeChallenge(v, oauth2.S256Challenge(v), "other") {
		t.Fatal("default verifier method")
	}
	extra := oauth2.ChallengeMethods{"custom": func(v string) string { return "custom:" + oauth2.S256Challenge(v) }}
	opts := oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", IsPublicSuffix: oauth2.IsPublicSuffix,
		Services: oauth2.ServerServices{Clock: now, Clients: &browserClients{}, Tokens: store, AuthorizationCodes: store},
		AuthorizationCode: &oauth2.AuthorizationCodeGrant{ExtraChallengeMethods: extra, Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			return oauth2.AuthorizationApproval{User: sub.User}, nil
		}}}
	server, err := oauth2.NewAuthorizationServer(opts)
	if err != nil {
		t.Fatal(err)
	}
	delete(extra, "custom")
	extra["unsafe"] = func(string) string { return "" }
	send := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		if method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	var meta map[string]json.RawMessage
	var methods []string
	if err = json.Unmarshal(send("GET", "/.well-known/oauth-authorization-server", "").Body.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(meta["code_challenge_methods_supported"], &methods); err != nil || !slices.Equal(methods, []string{"S256", "custom"}) {
		t.Fatal(methods, err)
	}
	const callback = "https://preview-one.example.org/cb"
	for _, tc := range []struct {
		method, challenge string
		allow             bool
	}{
		{"omitted", oauth2.S256Challenge(v), true}, {"custom", "custom:" + oauth2.S256Challenge(v), true}, {"custom", "", false}, {"", oauth2.S256Challenge(v), false},
		{"plain", v, false}, {"unsafe", "unused", false}, {"S256", "short", false},
	} {
		q := url.Values{"response_type": {"code"}, "redirect_uri": {callback}, "client_id": {"app"}, "code_challenge": {tc.challenge}}
		if tc.method != "omitted" {
			q.Set("code_challenge_method", tc.method)
		}
		w := send("GET", "/authorize?"+q.Encode(), "")
		u, err := w.Result().Location()
		if err != nil || w.Code != 302 {
			t.Fatal(w.Code, err)
		}
		code := u.Query().Get("code")
		if !tc.allow {
			if code != "" || u.Query().Get("error") != "invalid_request" {
				t.Fatalf("accepted %q", tc.method)
			}
			continue
		}
		if code == "" {
			t.Fatalf("authorize method %q: %q", tc.method, u.Query().Get("error"))
		}
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {callback}, "client_id": {"app"}, "code_verifier": {v}}
		if w := send("POST", "/token", form.Encode()); w.Code != 200 {
			t.Fatal(tc.method, w.Code, w.Body)
		}
	}
	opts.AuthorizationCode.ExtraChallengeMethods = oauth2.ChallengeMethods{"S256": func(string) string { return "fixed" }}
	if _, err := oauth2.NewAuthorizationServer(opts); err == nil {
		t.Fatal("replaced the built-in method")
	}
}
