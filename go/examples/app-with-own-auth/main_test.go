package main

import (
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

const origin = "https://app.example"

type browser struct {
	t   *testing.T
	app http.Handler
	jar *cookiejar.Jar
}

func newBrowser(t *testing.T) (*app, *browser) {
	t.Helper()
	a, err := newApp(t.Context(), origin, oauth2.MustSecret("web-secret"), oauth2.MustSecret("worker-secret"))
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	return a, &browser{t, a, jar}
}

func (b *browser) do(r *http.Request) *httptest.ResponseRecorder {
	for _, c := range b.jar.Cookies(r.URL) {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	b.app.ServeHTTP(w, r)
	b.jar.SetCookies(r.URL, w.Result().Cookies())
	return w
}

func (b *browser) get(target string, csrf bool) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	if csrf {
		r.Header.Set("X-CSRF", "1")
	}
	return b.do(r)
}

func (b *browser) post(target, from string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", from)
	return b.do(r)
}

// follow walks same-origin redirects and returns the last response.
func (b *browser) follow(w *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	for i := 0; i < 10 && w.Code >= 300 && w.Code < 400; i++ {
		next, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			b.t.Fatal(err)
		}
		next = (&url.URL{Scheme: "https", Host: "app.example"}).ResolveReference(next)
		if next.Host != "app.example" {
			b.t.Fatalf("redirect left the app: %s", next)
		}
		w = b.get(next.String(), false)
	}
	return w
}

// startSignIn starts at /auth/login and returns the sign-in page's return_to.
func (b *browser) startSignIn() string {
	page := b.follow(b.get(origin+"/auth/login", false))
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `name="return_to"`) {
		b.t.Fatalf("sign-in page: %d %s", page.Code, page.Body)
	}
	return b.returnTo(page.Body.String())
}

func (b *browser) returnTo(body string) string {
	const marker = `name="return_to" value="`
	rest := body[strings.Index(body, marker)+len(marker):]
	raw := rest[:strings.Index(rest, `"`)]
	return strings.NewReplacer("&amp;", "&", "&#43;", "+", "&#34;", `"`, "&#39;", "'").Replace(raw)
}

func (b *browser) signIn(username, password string) *httptest.ResponseRecorder {
	target := b.startSignIn()
	return b.post(origin+"/login", origin, url.Values{"return_to": {target}, "username": {username}, "password": {password}})
}

func TestEachUserGetsOnlyTheScopeTheyMayHold(t *testing.T) {
	for _, tc := range []struct {
		user  string
		admin int
	}{{"user", 403}, {"admin", 200}} {
		t.Run(tc.user, func(t *testing.T) {
			_, b := newBrowser(t)
			if got := b.get(origin+"/api/me", true).Code; got != 401 {
				t.Fatalf("before sign-in: %d", got)
			}
			if got := b.follow(b.signIn(tc.user, "password")); got.Code != 200 {
				t.Fatalf("sign-in ended at %d %s", got.Code, got.Body)
			}
			me := b.get(origin+"/api/me", true)
			if me.Code != 200 || !strings.Contains(me.Body.String(), `"user":"`+tc.user+`"`) {
				t.Fatalf("/api/me: %d %s", me.Code, me.Body)
			}
			if got := b.get(origin+"/api/write", true).Code; got != 200 {
				t.Errorf("/api/write: %d", got)
			}
			if got := b.get(origin+"/api/admin", true).Code; got != tc.admin {
				t.Errorf("/api/admin: got %d, want %d", got, tc.admin)
			}
			if got := b.get(origin+"/api/me", false).Code; got != 403 {
				t.Errorf("missing X-CSRF: got %d, want 403", got)
			}
		})
	}
}

func TestSignInRefusals(t *testing.T) {
	_, b := newBrowser(t)
	if got := b.signIn("user", "wrong"); got.Code != http.StatusUnauthorized {
		t.Errorf("wrong password: %d", got.Code)
	}
	target := b.startSignIn()
	if got := b.post(origin+"/login", "https://evil.example", url.Values{"return_to": {target}, "username": {"user"}, "password": {"password"}}); got.Code != http.StatusForbidden {
		t.Errorf("cross-site sign-in: %d", got.Code)
	}
	for _, bad := range []string{"https://evil.example/oauth2/authorize?x=1", "//evil.example/oauth2/authorize", "/somewhere-else"} {
		if got := b.post(origin+"/login", origin, url.Values{"return_to": {bad}, "username": {"user"}, "password": {"password"}}); got.Code != http.StatusBadRequest {
			t.Errorf("return_to %q: %d", bad, got.Code)
		}
		if got := b.get(origin+"/login?"+url.Values{"return_to": {bad}}.Encode(), false); got.Header().Get("Location") != "/auth/login" {
			t.Errorf("login page with return_to %q: %d %s", bad, got.Code, got.Header().Get("Location"))
		}
	}
}

func TestSignOutEndsBothSessions(t *testing.T) {
	a, b := newBrowser(t)
	b.follow(b.signIn("user", "password"))
	logout := httptest.NewRequest(http.MethodPost, origin+"/auth/logout", nil)
	logout.Header.Set("Origin", origin)
	logout.Header.Set("X-CSRF", "1")
	b.follow(b.do(logout))
	if got := b.get(origin+"/api/me", true).Code; got != 401 {
		t.Errorf("after sign-out: %d", got)
	}
	if n := len(a.sessions.rows); n != 0 {
		t.Errorf("identity provider sessions left: %d", n)
	}
	page := b.follow(b.get(origin+"/auth/login", false))
	if !strings.Contains(page.Body.String(), "<h1>Sign in</h1>") {
		t.Errorf("signing in again skipped the sign-in page: %d", page.Code)
	}
}

func TestMachineClientTokenReachesTheAPI(t *testing.T) {
	a, _ := newBrowser(t)
	r := httptest.NewRequest(http.MethodPost, origin+"/oauth2/token", strings.NewReader("grant_type=client_credentials&scope=read"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.SetBasicAuth("worker", "worker-secret")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	body := w.Body.String()
	const key = `"access_token":"`
	if w.Code != 200 || !strings.Contains(body, key) {
		t.Fatalf("token: %d %s", w.Code, body)
	}
	token := body[strings.Index(body, key)+len(key):]
	token = token[:strings.Index(token, `"`)]
	call := httptest.NewRequest(http.MethodGet, origin+"/api/me", nil)
	call.Header.Set("Authorization", "Bearer "+token)
	got := httptest.NewRecorder()
	a.ServeHTTP(got, call)
	if got.Code != 200 || !strings.Contains(got.Body.String(), `"client":"worker"`) {
		t.Errorf("bearer call: %d %s", got.Code, got.Body)
	}
}

func TestNoMachineClientGetsAdmin(t *testing.T) {
	a, _ := newBrowser(t)
	for _, tc := range []struct{ scope, want string }{
		{"read admin", `"scope":"read"`},
		{"admin", `"error":"invalid_scope"`},
	} {
		r := httptest.NewRequest(http.MethodPost, origin+"/oauth2/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}, "scope": {tc.scope}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.SetBasicAuth("worker", "worker-secret")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("scope %q: %d %s", tc.scope, w.Code, w.Body)
		}
	}
}

func TestABareEndSessionLinkSignsNobodyOut(t *testing.T) {
	a, b := newBrowser(t)
	b.follow(b.signIn("user", "password"))
	b.get(origin+"/oauth2/end_session", false)
	if n := len(a.sessions.rows); n != 1 {
		t.Errorf("identity provider sessions after a bare end_session: %d", n)
	}
	if got := b.get(origin+"/api/me", true).Code; got != 200 {
		t.Errorf("BFF session after a bare end_session: %d", got)
	}
}
