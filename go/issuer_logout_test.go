package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestInteractiveIssuerLogout(t *testing.T) {
	store, _, now := memoryFixture(t)
	const issuer = "https://issuer.example"
	key, err := oauth2.GenerateSigningKey("ES256")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(key)
	if err != nil {
		t.Fatal(err)
	}
	token := func(typ, iss string, aud any, exp any) string {
		t.Helper()
		claims := map[string]any{"sub": "alice", "iss": iss, "aud": aud, "exp": exp}
		signed, err := keys.SignJWT("", typ, claims)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	past := now().Unix() - 60
	current := token("JWT", issuer, []string{"first", "app"}, past)
	var seen []oauth2.LogoutRequest
	var result oauth2.LogoutResult
	options := oauth2.AuthorizationServerOptions{Issuer: issuer, SigningKeys: keys, Services: oauth2.ServerServices{Clients: &browserClients{}, Clock: now, Tokens: store}, HandleEndSession: func(_ context.Context, _ *http.Request, req oauth2.LogoutRequest) (oauth2.LogoutResult, error) {
		seen = append(seen, req)
		return result, nil
	}}
	server, err := oauth2.NewAuthorizationServer(options)
	if err != nil {
		t.Fatal(err)
	}
	get := func(q url.Values) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		server.ServeHTTP(w, httptest.NewRequest("GET", "/end_session?"+q.Encode(), nil))
		return w
	}
	cookies := []string{"session=; Max-Age=0", "device=; Max-Age=0"}
	result = oauth2.LogoutResult{Fallback: "/signed-out", Headers: http.Header{"Set-Cookie": cookies, "Location": {"https://other.example/"}, "Cache-Control": {"public"}}}
	q := url.Values{"client_id": {"app"}, "id_token_hint": {current}, "post_logout_redirect_uri": {"https://app.example/bye"}, "state": {"ready"}, "logout_hint": {"chooser"}}
	w := get(q)
	if w.Code != 302 || w.Header().Get("Location") != "https://app.example/bye?state=ready" || !slices.Equal(w.Header().Values("Set-Cookie"), cookies) || w.Header().Get("Cache-Control") != "no-store" || len(seen) != 1 {
		t.Fatalf("%d %v %#v", w.Code, w.Header(), seen)
	}
	req := seen[0]
	if req.VerifiedSubject != "alice" || req.Client == nil || req.Client.ClientID() != "app" || req.LogoutHint == nil || *req.LogoutHint != "chooser" {
		t.Fatal(req)
	}
	q.Set("client_id", "other")
	if w = get(q); w.Code != 400 || len(seen) != 1 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal(w.Code, len(seen))
	}
	q.Set("client_id", "app")
	result.Refused = true
	if w = get(q); w.Code != 302 || w.Header().Get("Location") != "/signed-out" || w.Header().Get("Set-Cookie") != "" {
		t.Fatal(w.Code, w.Header())
	}
	result.Fallback = ""
	if w = get(q); w.Code != 204 || w.Header().Get("Location") != "" {
		t.Fatal(w.Code, w.Header())
	}
	result.Refused = false
	result.Fallback = "/signed-out"
	for _, hint := range []string{"", "invalid", token("at+jwt", issuer, "app", past), token("JWT", "https://elsewhere.example", "app", past), token("JWT", issuer, "app", nil)} {
		q := url.Values{"client_id": {"unknown"}, "post_logout_redirect_uri": {"https://other.example/bye"}}
		if hint != "" {
			q.Set("id_token_hint", hint)
		}
		w := get(q)
		latest := seen[len(seen)-1]
		if w.Code != 302 || w.Header().Get("Location") != "/signed-out" || latest.VerifiedSubject != "" || latest.Client != nil || latest.LogoutHint != nil {
			t.Fatal(w.Code, w.Header(), latest)
		}
	}
	for _, raw := range []string{"//other.example/", "/%2fother.example", "/\\other.example", "javascript:alert(1)", "signed-out"} {
		result.Fallback = raw
		w := get(nil)
		if w.Code != 500 || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
			t.Fatal(raw, w.Code, w.Header())
		}
	}
	options.EndSession = func(context.Context, *http.Request, string) error { return nil }
	if _, err := oauth2.NewAuthorizationServer(options); err == nil {
		t.Fatal("accepted two callbacks")
	}
}
