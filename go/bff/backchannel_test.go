package bff

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestLogoutWhileRefreshing(t *testing.T) {
	ctx := t.Context()
	now := func() time.Time { return time.Unix(10, 0) }
	store, err := NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	binding := LogoutBinding{Issuer: "https://issuer.example", ClientID: "client", LogoutSubject: oauth2.LogoutSubject{SID: new(oauth2.MustSecret("same-sid")), Subject: "user"}}
	create := func(b LogoutBinding) string {
		t.Helper()
		cookie, err := store.Create(ctx, Session{Tokens: TokenBundle{AccessToken: oauth2.MustSecret("token")}, CreatedAt: now().UnixMilli(), Logout: &b})
		if err != nil {
			t.Fatal(err)
		}
		return cookie
	}
	cookie := create(binding)
	second := binding
	second.ClientID = "other"
	otherClient := create(second)
	second = binding
	second.Issuer = "https://other.example"
	otherIssuer := create(second)
	err = store.WithRefreshLock(ctx, cookie, func(lease SessionLease) error {
		session, err := lease.Read(ctx)
		if err != nil {
			return err
		}
		if err := store.DestroyByLogout(ctx, binding); err != nil {
			return err
		}
		return lease.Update(ctx, *session)
	})
	if !errors.Is(err, ErrSession) {
		t.Fatal("refresh lease survived logout", err)
	}
	for _, c := range []string{otherClient, otherIssuer} {
		if s, err := store.Read(ctx, c); err != nil || s == nil {
			t.Fatal("unrelated session lost", err)
		}
	}
}

func TestBackchannelRejectsMalformedFormBeforeVerification(t *testing.T) {
	now := func() time.Time { return time.Unix(10, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "rp", Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(context.Context, string) (oauth2.LogoutSubject, error) {
		t.Fatal("verifier received malformed request")
		return oauth2.LogoutSubject{}, nil
	}
	h, err := New(Options{Client: client, Origin: "https://app.example", Clock: now, Sessions: store, BackchannelLogout: &BackchannelLogoutOptions{Store: store, MaxBodyBytes: 35, VerifyLogoutToken: verify}})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", "logout_token=", "logout_token=a&logout_token=b", "logout_token=a&bad=%", "logout_token=" + strings.Repeat("s", 40)} {
		req := httptest.NewRequest(http.MethodPost, "/auth/backchannel?logout_token=query", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 400 || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(w.Code, w.Header())
		}
	}
}

func TestStrictSessionReplacementAcrossIssuerRedirect(t *testing.T) {
	ctx := t.Context()
	now := func() time.Time { return time.Unix(10, 0) }
	mux := http.NewServeMux()
	issuer := httptest.NewServer(mux)
	defer issuer.Close()
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": issuer.URL, "authorization_endpoint": issuer.URL + "/authorize", "token_endpoint": issuer.URL + "/token"})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "new", "token_type": "Bearer"})
	})
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer.URL, ClientID: "rp", Clock: now, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h, err := New(Options{Client: client, Origin: "https://app.example", Clock: now, Sessions: store, SessionCookieSameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	old, err := store.Create(ctx, Session{Tokens: TokenBundle{AccessToken: oauth2.MustSecret("old")}, CreatedAt: now().UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	login.AddCookie(&http.Cookie{Name: sessionCookie, Value: old})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, login)
	target, err := w.Result().Location()
	if err != nil || w.Code != 302 {
		t.Fatal("login redirect", err, w.Code)
	}
	callback := httptest.NewRequest(http.MethodGet, "/auth/callback?code=new&state="+target.Query().Get("state"), nil)
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == pendingCookie && cookie.SameSite == http.SameSiteLaxMode {
			callback.AddCookie(cookie)
		}
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, callback)
	if w.Code != 302 {
		t.Fatal("callback", w.Code, w.Body.String())
	}
	if session, err := store.Read(ctx, old); err != nil || session != nil {
		t.Fatal("previous session survived strict callback", err)
	}
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name == sessionCookie && cookie.Value != "" && cookie.SameSite == http.SameSiteStrictMode {
			return
		}
	}
	t.Fatal("missing strict replacement cookie")
}

type recordedAuthRequests struct {
	oauth2.AuthRequestStorage
	last oauth2.AuthRequestRecord
}

func (s *recordedAuthRequests) Set(ctx context.Context, key string, r oauth2.AuthRequestRecord) error {
	s.last = r
	return s.AuthRequestStorage.Set(ctx, key, r)
}

func TestStrictSignInRecordsASessionIDOfAtMost512UTF16Units(t *testing.T) {
	now := func() time.Time { return time.Unix(10, 0) }
	issuer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host, "authorization_endpoint": "http://" + r.Host + "/authorize", "token_endpoint": "http://" + r.Host + "/token"})
	}))
	defer issuer.Close()
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer.URL, ClientID: "rp", Clock: now, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	memory, err := oauth2.NewMemoryAuthRequestStorage(now, 10)
	if err != nil {
		t.Fatal(err)
	}
	records := &recordedAuthRequests{AuthRequestStorage: memory}
	h, err := New(Options{Client: client, Origin: "https://app.example", Clock: now, Sessions: store, AuthRequests: records, SessionCookieSameSite: http.SameSiteStrictMode})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		length   int
		recorded bool
	}{{512, true}, {513, false}} {
		login := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
		login.AddCookie(&http.Cookie{Name: sessionCookie, Value: strings.Repeat("a", tc.length)})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, login)
		if w.Code != 302 {
			t.Fatal("login", w.Code, w.Body.String())
		}
		if (records.last.ReplacesSession.Expose() != "") != tc.recorded {
			t.Fatalf("a %d-unit session id recorded %v", tc.length, !tc.recorded)
		}
	}
}

func TestLogoutBindingMatches(t *testing.T) {
	at := func(sub, sid string) LogoutBinding {
		b := LogoutBinding{Issuer: "https://issuer.example", ClientID: "client", LogoutSubject: oauth2.LogoutSubject{Subject: sub}}
		if sid != "" {
			b.SID = new(oauth2.MustSecret(sid))
		}
		return b
	}
	invalid := at("op-1", "")
	invalid.SID = new(oauth2.Secret)
	if validLogoutSubject(invalid.LogoutSubject) {
		t.Fatal("accepted empty SID")
	}
	other := at("op-1", "")
	other.ClientID = "other"
	for _, tc := range []struct {
		name            string
		target, session LogoutBinding
		want            bool
	}{
		{"empty SID never matches", invalid, invalid, false},
		{"empty SID disables subject fallback", invalid, at("op-1", ""), false},
		{"same sid", at("", "S1"), at("op-1", "S1"), true},
		{"other sid", at("op-1", "S1"), at("op-1", "S2"), false},
		{"sid against a session without one matches the subject", at("op-1", "S1"), at("op-1", ""), true},
		{"sid alone against a session without one", at("", "S1"), at("op-1", ""), false},
		{"subject alone", at("op-1", ""), at("op-1", "S2"), true},
		{"other subject", at("op-2", ""), at("op-1", ""), false},
		{"other client", at("op-1", ""), other, false},
		{"session without a binding", at("op-1", ""), LogoutBinding{}, false},
	} {
		if got := tc.target.Matches(tc.session); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBackchannelRefusesASpentJTIWithAReplayStore(t *testing.T) {
	now := func() time.Time { return time.Unix(10, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "rp", Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	store, err := NewMemorySessionStore(now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(context.Context, string) (oauth2.LogoutSubject, error) {
		return oauth2.LogoutSubject{Subject: "op-1"}, nil
	}
	h, err := New(Options{Client: client, Origin: "https://app.example", Clock: now, Sessions: store, BackchannelLogout: &BackchannelLogoutOptions{Store: store, VerifyLogoutToken: verify, Replay: oauth2.NewMemoryDPoPReplayStore(now)}})
	if err != nil {
		t.Fatal(err)
	}
	jwt := func(claims string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
	}
	post := func(token string) int {
		req := httptest.NewRequest(http.MethodPost, "/auth/backchannel", strings.NewReader("logout_token="+token))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	token := jwt(`{"jti":"j-1","exp":100}`)
	if got := post(token); got != 200 {
		t.Fatal("first use", got)
	}
	for name, tok := range map[string]string{"replayed": token, "no jti": jwt(`{"exp":100}`), "empty jti": jwt(`{"jti":"","exp":100}`), "no exp": jwt(`{"jti":"j-2"}`), "string exp": jwt(`{"jti":"j-2","exp":"soon"}`), "huge exp": jwt(`{"jti":"j-2","exp":1e300}`), "not a JWT": "abc", "bad payload": "a.!!.c", "not JSON": "a.bm90.c"} {
		if got := post(tok); got != 400 {
			t.Error(name, got)
		}
	}
	if got := post(jwt(`{"jti":"j-3","exp":100}`)); got != 200 {
		t.Error("fresh jti", got)
	}
}
