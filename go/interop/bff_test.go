//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func TestBFFWithTypeScriptIssuer(t *testing.T) {
	const browser = "https://bff.example"
	issuer := tsServer(t)
	raw, err := os.ReadFile("../../conformance/fixtures/seeds/default.json")
	if err != nil {
		t.Fatal(err)
	}
	var seed map[string]json.RawMessage
	if err = json.Unmarshal(raw, &seed); err != nil {
		t.Fatal(err)
	}
	seed["clients"] = json.RawMessage(`[{"id":"web-app","secret":"web-app-secret","redirect_uris":["https://bff.example/auth/callback"],"grant_types":["authorization_code","refresh_token"]}]`)
	raw, _ = json.Marshal(seed)
	req, _ := http.NewRequestWithContext(t.Context(), "POST", issuer+"/__conformance/reset", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatal("reset", res.StatusCode)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get("Cookie") != "" || r.URL.Path != "/v1/me" || r.URL.Query().Get("tenant") != "pinned" {
			t.Error("proxy changed target or disclosed cookie")
		}
		w.Header().Set("Set-Cookie", "do-not-forward=this")
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	sessions, err := bff.NewMemorySessionStore(clock, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	requests, err := oauth2.NewMemoryAuthRequestStorage(clock, 128)
	if err != nil {
		t.Fatal(err)
	}
	newReplica := func() *bff.Handler {
		client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer, ClientID: "web-app", ClientSecret: oauth2.MustSecret("web-app-secret"), Clock: clock, HTTPClient: upstream.Client(), AllowLoopbackHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		h, err := bff.New(bff.Options{Client: client, AuthRequests: requests, Clock: clock, Sessions: sessions, Origin: browser, Scope: testScope(t, "openid email offline_access"), ProxyBase: upstream.URL + "/v1?tenant=pinned",
			ResolveUser: func(ctx context.Context, token *oauth2.ClientToken) (map[string]json.RawMessage, error) {
				req, _ := http.NewRequestWithContext(ctx, "GET", issuer+"/userinfo", nil)
				res, err := client.DoResource(ctx, req, issuer, token)
				if err != nil {
					return nil, err
				}
				defer res.Body.Close()
				var user map[string]json.RawMessage
				err = json.NewDecoder(res.Body).Decode(&user)
				return user, err
			}})
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := newReplica()
	cookies := map[string]*http.Cookie{}
	send := func(method, path, site string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, browser+path, nil)
		if path == "/auth/session" || strings.HasPrefix(path, "/api/") || method == "POST" {
			r.Header.Set("x-csrf", "1")
		}
		if site != "" {
			r.Header.Set("Origin", site)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" {
				t.Fatal("unsafe session cookie")
			}
			if c.MaxAge < 0 {
				delete(cookies, c.Name)
			} else {
				cookies[c.Name] = c
			}
		}
		return w
	}
	w := send("GET", "/auth/login", "")
	if w.Code != 302 {
		t.Fatal("login", w.Code)
	}
	noRedirect := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ = http.NewRequestWithContext(t.Context(), "GET", w.Header().Get("Location"), nil)
	res, err = noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	cb, err := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != 302 || err != nil || cb.Host != "bff.example" {
		t.Fatal("issuer refused login")
	}
	// Finish on another handler, with a separate direct client and discovery
	// cache. Neither a foreign browser nor a changed session can burn the row.
	h = newReplica()
	browserCookies := cookies
	cookies = map[string]*http.Cookie{"__Host-oauth2_login_state": {Name: "__Host-oauth2_login_state", Value: "foreign"}}
	if w = send("GET", cb.RequestURI(), ""); w.Code != 400 {
		t.Fatal("foreign browser claimed pending login", w.Code)
	}
	cookies = browserCookies
	cookies["__Host-oauth2_session"] = &http.Cookie{Name: "__Host-oauth2_session", Value: "changed"}
	if w = send("GET", cb.RequestURI(), ""); w.Code != 400 {
		t.Fatal("changed session claimed pending login", w.Code)
	}
	delete(cookies, "__Host-oauth2_session")
	if w = send("GET", cb.RequestURI(), ""); w.Code != 302 {
		t.Fatal("callback", w.Code, w.Body.String())
	}
	if w = send("GET", cb.RequestURI(), ""); w.Code != 400 {
		t.Fatal("replayed callback accepted")
	}
	w = send("GET", "/auth/session", "")
	var probe struct {
		IsAuthenticated bool
		User            struct{ Sub string }
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &probe) != nil || !probe.IsAuthenticated || probe.User.Sub != "user-alice" || strings.Contains(strings.ToLower(w.Body.String()), "token") {
		t.Fatal("session probe omitted user or exposed credentials")
	}
	if w = send("GET", "/api/me?tenant=other", ""); w.Code != 200 || w.Header().Get("Set-Cookie") != "" {
		t.Fatal("proxy", w.Code)
	}
	if w = send("POST", "/auth/logout", "https://other.example"); w.Code != 403 {
		t.Fatal("accepted cross-site logout")
	}
	if w = send("POST", "/auth/logout", browser); w.Code != 303 {
		t.Fatal("logout", w.Code)
	}
	if w = send("GET", "/api/me", ""); w.Code != 401 {
		t.Fatal("ended session reached upstream")
	}
}
