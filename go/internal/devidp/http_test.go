package devidp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDevelopmentProvider(t *testing.T) {
	c := defaults()
	c.Consent = "prompt"
	c.Issuer = "https://issuer.example"
	c.Clients[0].Format = "jwt"
	c.Clients[0].Audience = "api"
	keys, algorithms, err := c.keys("")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(algorithms, ",") != "ES256,RS256" {
		t.Fatalf("default signing algorithms: %v", algorithms)
	}
	clock := func() time.Time { return time.Unix(100000, 0) }
	p, err := newProvider(t.Context(), c, clock, keys, "test-admin-credential")
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(p)
	defer ts.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	send := func(method, path, body string, headers map[string]string, cookies ...*http.Cookie) (*http.Response, string) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), method, ts.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		for _, v := range cookies {
			r.AddCookie(v)
		}
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		return res, string(raw)
	}
	jsonAdmin := map[string]string{"Content-Type": "application/json", "X-Admin-Token": "test-admin-credential"}
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	res, raw := send("GET", "/.well-known/openid-configuration", "", nil)
	if res.StatusCode != 200 || !strings.Contains(raw, c.Issuer) {
		t.Fatal("discovery", res.StatusCode)
	}
	for _, tc := range []struct {
		headers map[string]string
		status  int
	}{{nil, 401}, {map[string]string{"X-Admin-Token": "test-admin-credential"}, 415}, {map[string]string{"X-Admin-Token": "test-admin-credential", "Origin": "https://app.example"}, 403}} {
		res, _ = send("POST", "/__admin/reset", "{}", tc.headers)
		if res.StatusCode != tc.status {
			t.Fatal(res.StatusCode, tc.status)
		}
	}
	res, raw = send("GET", "/__admin/state", "", jsonAdmin)
	if res.StatusCode != 200 || strings.Contains(raw, "dev-secret") || strings.Contains(raw, "password") {
		t.Fatal("admin state leaked credentials")
	}
	res, raw = send("POST", "/__admin/tokens", `{"userId":"user-alice","clientId":"dev-client","scope":"openid email"}`, jsonAdmin)
	var bundle struct {
		Access string `json:"access_token"`
		ID     string `json:"id_token"`
	}
	if json.Unmarshal([]byte(raw), &bundle) != nil || res.StatusCode != 200 || strings.Count(bundle.Access, ".") != 2 || bundle.ID == "" {
		t.Fatalf("admin issuance status %d", res.StatusCode)
	}
	res, raw = send("GET", "/userinfo", "", map[string]string{"Authorization": "Bearer " + bundle.Access})
	if res.StatusCode != 200 || !strings.Contains(raw, "alice@example.com") || strings.Contains(raw, `"name"`) {
		t.Fatal("userinfo failed scope projection", res.StatusCode)
	}
	verifier := oauth2.NewVerifier()
	q := url.Values{"client_id": {"dev-public-client"}, "scope": {"openid profile"}, "response_type": {"code"}, "redirect_uri": {c.Clients[1].Redirects[0]}, "state": {"saved-state"}, "code_challenge": {oauth2.S256Challenge(verifier)}, "code_challenge_method": {"S256"}}
	target := "/authorize?" + q.Encode()
	res, raw = send("GET", target, "", nil)
	if res.StatusCode != 200 || !strings.Contains(raw, "Sign in") {
		t.Fatal("login page", res.StatusCode)
	}
	formToken := func(html string) string {
		m := regexp.MustCompile(`name="form_token" value="([^"]+)"`).FindStringSubmatch(html)
		if len(m) != 2 {
			t.Fatal("missing form token")
		}
		return m[1]
	}
	browser := res.Cookies()[0]
	f := url.Values{"return_to": {target}, "username": {"alice@example.com"}, "password": {"wrong"}}
	res, _ = send("POST", "/login", f.Encode(), form, browser)
	if res.StatusCode != 403 {
		t.Fatal("missing form token allowed")
	}
	f.Set("form_token", formToken(raw))
	res, _ = send("POST", "/login", f.Encode(), form, browser)
	if res.StatusCode != 401 || len(res.Cookies()) != 0 {
		t.Fatal("bad password accepted")
	}
	f.Set("password", "password")
	res, _ = send("POST", "/login", f.Encode(), form, browser)
	if res.StatusCode != 403 {
		t.Fatal("reused form allowed")
	}
	_, raw = send("GET", target, "", nil, browser)
	f.Set("form_token", formToken(raw))
	res, _ = send("POST", "/login", f.Encode(), form, browser)
	if res.StatusCode != 303 || len(res.Cookies()) != 1 {
		t.Fatal("login failed", res.StatusCode)
	}
	cookie := res.Cookies()[0]
	if !cookie.HttpOnly || !cookie.Secure {
		t.Fatal("session cookie missing protection")
	}
	res, raw = send("GET", target, "", nil, cookie, browser)
	if res.StatusCode != 200 || !strings.Contains(raw, "Authorize dev-public-client") {
		t.Fatal("consent", res.StatusCode)
	}
	f = url.Values{"return_to": {target}, "decision": {"approve"}, "form_token": {formToken(raw)}}
	res, _ = send("POST", "/consent", f.Encode(), form, cookie, browser)
	if res.StatusCode != 303 || len(res.Cookies()) != 1 {
		t.Fatal("consent submission", res.StatusCode)
	}
	res, _ = send("GET", target, "", nil, cookie, res.Cookies()[0])
	loc, err := res.Location()
	if err != nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != "saved-state" {
		t.Fatal("approval failed", res.StatusCode)
	}
	f = url.Values{"grant_type": {"authorization_code"}, "client_id": {"dev-public-client"}, "redirect_uri": {c.Clients[1].Redirects[0]}, "code": {loc.Query().Get("code")}, "code_verifier": {verifier}}
	res, raw = send("POST", "/token", f.Encode(), form)
	if res.StatusCode != 200 || !strings.Contains(raw, `"id_token"`) {
		t.Fatal("public PKCE exchange", res.StatusCode)
	}
	res, _ = send("POST", "/token", f.Encode(), form)
	if res.StatusCode == 200 {
		t.Fatal("code reused")
	}
	res, _ = send("POST", "/__admin/reset", "{}", jsonAdmin)
	if res.StatusCode != 200 {
		t.Fatal("reset failed")
	}
	res, _ = send("GET", "/userinfo", "", map[string]string{"Authorization": "Bearer " + bundle.Access})
	if res.StatusCode == 200 {
		t.Fatal("reset retained credentials")
	}
}
func TestConfigAndBindGuard(t *testing.T) {
	for _, raw := range []string{`{"Clients":[]}`, `{"users":[{"ID":"bad"}]}`, `{"port":null}`, `{"port":0,"port":1}`} {
		if _, err := loadConfig([]byte(raw)); err == nil {
			t.Fatal("accepted", raw)
		}
	}
	c, err := loadConfig([]byte(`{"clients":[{"id":"app","redirectUris":["https://app.example/cb"]}]}`))
	if err != nil || c.Clients[0].Secret != nil || c.Clients[0].Owner != "" {
		t.Fatal("inherited demo credential", err)
	}
	if err = Run(context.Background(), []string{"--hostname", "0.0.0.0"}, io.Discard, io.Discard, time.Now); err == nil {
		t.Fatal("unrestricted bind")
	}
}

func TestLoopbackListenerHosts(t *testing.T) {
	h := loopbackHandler(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }), "issuer.example", "127.0.0.1", "9000")
	for _, tc := range []struct {
		host   string
		status int
	}{{"issuer.example", 204}, {"localhost:9000", 204}, {"[::1]:9000", 204}, {"localhost:9001", 421}, {"foreign.example:9000", 421}} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = tc.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatal(tc.host, w.Code)
		}
	}
}
