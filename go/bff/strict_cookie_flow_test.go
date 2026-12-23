package bff_test

import (
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func TestStrictEncryptedCookiesReplaceTheSessionOnRepeatedSignIn(t *testing.T) {
	const origin = "https://reports.example"
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	issuer := exampleIssuer(origin, clock)
	defer issuer.Close()
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer.URL, ClientID: "reports", ClientSecret: oauth2.MustSecret("example-secret"), Clock: clock, HTTPClient: issuer.Client()})
	if err != nil {
		t.Fatal(err)
	}
	keys, err := bff.NewCookieKeys([][]byte{[]byte("a sufficiently long secret for the strict cookie flow")}, "strict", clock)
	if err != nil {
		t.Fatal(err)
	}
	h, err := bff.New(bff.Options{Client: client, Origin: origin, Clock: clock, SessionCookieSameSite: http.SameSiteStrictMode, EncryptedCookies: &bff.EncryptedCookieOptions{Keys: keys, Uses: bff.NewMemoryCookieUses(clock)}})
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	call := func(target string, extra ...*http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for _, cookie := range append(jar.Cookies(req.URL), extra...) {
			req.AddCookie(cookie)
		}
		req.Header.Set("X-CSRF", "1")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		jar.SetCookies(req.URL, rec.Result().Cookies())
		return rec
	}
	noRedirect := &http.Client{Transport: issuer.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	signIn := func() {
		t.Helper()
		login := call(origin + "/auth/login")
		approval, err := noRedirect.Get(login.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		approval.Body.Close()
		callback, err := approval.Location()
		if err != nil {
			t.Fatal(err)
		}
		if w := call(callback.String()); w.Code != 302 {
			t.Fatal("callback", w.Code, w.Body.String())
		}
	}
	authenticated := func(extra ...*http.Cookie) bool {
		var body struct{ IsAuthenticated bool }
		w := call(origin+"/auth/session", extra...)
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code == 200 && body.IsAuthenticated
	}
	sessionCookie := func() *http.Cookie {
		u, _ := url.Parse(origin)
		for _, c := range jar.Cookies(u) {
			if c.Name == "__Host-oauth2_session" {
				return c
			}
		}
		t.Fatal("no session cookie")
		return nil
	}
	signIn()
	if !authenticated() {
		t.Fatal("first sign-in")
	}
	first := sessionCookie()
	signIn()
	if !authenticated() || sessionCookie().Value == first.Value {
		t.Fatal("second sign-in did not replace the session")
	}
	jar, _ = cookiejar.New(nil)
	if authenticated(first) {
		t.Fatal("the replaced session cookie still authenticates")
	}
}
