package devidp

import (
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

func TestRequirePKCEFalseAndAutomaticConsentServePromptConsentWithoutAChallenge(t *testing.T) {
	for _, requirePKCE := range []bool{true, false} {
		c := defaults()
		c.Issuer = "https://issuer.example"
		c.RequirePKCE = requirePKCE
		keys, _, err := c.keys("")
		if err != nil {
			t.Fatal(err)
		}
		p, err := newProvider(t.Context(), c, func() time.Time { return time.Unix(100000, 0) }, keys, "test-admin-credential")
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(p)
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		send := func(method, path, body string, cookies ...*http.Cookie) (*http.Response, string) {
			t.Helper()
			r, _ := http.NewRequestWithContext(t.Context(), method, ts.URL+path, strings.NewReader(body))
			if method == "POST" {
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
			for _, v := range cookies {
				r.AddCookie(v)
			}
			res, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			raw, _ := io.ReadAll(res.Body)
			return res, string(raw)
		}
		redirect := c.Clients[0].Redirects[0]
		q := url.Values{"client_id": {"dev-client"}, "scope": {"openid offline_access"}, "nonce": {"login-nonce"}, "prompt": {"consent"}, "response_type": {"code"}, "redirect_uri": {redirect}, "state": {"s"}}
		target := "/authorize?" + q.Encode()
		res, raw := send("GET", target, "")
		if requirePKCE {
			loc, err := res.Location()
			if err != nil || loc.Query().Get("error") != "invalid_request" {
				t.Fatalf("requirePKCE true answered %d %v", res.StatusCode, loc)
			}
			ts.Close()
			continue
		}
		m := regexp.MustCompile(`name="form_token" value="([^"]+)"`).FindStringSubmatch(raw)
		if res.StatusCode != 200 || len(m) != 2 {
			t.Fatal("login page", res.StatusCode)
		}
		browser := res.Cookies()[0]
		f := url.Values{"return_to": {target}, "username": {"alice@example.com"}, "password": {"password"}, "form_token": {m[1]}}
		res, _ = send("POST", "/login", f.Encode(), browser)
		if res.StatusCode != 303 {
			t.Fatal("login", res.StatusCode)
		}
		res, _ = send("GET", target, "", res.Cookies()[0], browser)
		loc, err := res.Location()
		if err != nil || loc.Query().Get("code") == "" {
			t.Fatalf("prompt=consent under automatic consent: %d %v", res.StatusCode, loc)
		}
		f = url.Values{"grant_type": {"authorization_code"}, "redirect_uri": {redirect}, "code": {loc.Query().Get("code")}}
		r, _ := http.NewRequestWithContext(t.Context(), "POST", ts.URL+"/token", strings.NewReader(f.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Authorization", oauth2.BasicAuth("dev-client", "dev-secret"))
		tok, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(tok.Body)
		tok.Body.Close()
		if tok.StatusCode != 200 || !strings.Contains(string(body), `"refresh_token"`) || !strings.Contains(string(body), `"id_token"`) {
			t.Fatalf("exchange without a verifier: %d %s", tok.StatusCode, body)
		}
		ts.Close()
	}
}
