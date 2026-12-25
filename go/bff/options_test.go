package bff_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func optionsFixture(t *testing.T) (bff.Options, *bff.MemorySessionStore) {
	t.Helper()
	clock := func() time.Time { return time.Unix(1000, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	store, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return bff.Options{Origin: "https://app.example", Client: client, Sessions: store, Clock: clock}, store
}

func TestNewRefusesInconsistentOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	keys, err := bff.NewCookieKeys([][]byte{make([]byte, 32)}, "", clock)
	if err != nil {
		t.Fatal(err)
	}
	encrypted := &bff.EncryptedCookieOptions{Keys: keys, Uses: bff.NewMemoryCookieUses(clock)}
	longLived, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "https://issuer.example", ClientID: "app", Clock: clock, AuthRequestTTL: 1 << 62})
	if err != nil {
		t.Fatal(err)
	}
	noIssuer, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: "https://issuer.example/token", ClientID: "app", Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	resolve := func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error) { return nil, nil }
	tooLong := -2
	negative := -time.Second
	cases := map[string]func(*bff.Options, *bff.MemorySessionStore){
		"duplicate paths": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Paths = bff.Paths{Login: "/auth/x", Logout: "/auth/x"}
		},
		"CSRF header with spaces": func(o *bff.Options, _ *bff.MemorySessionStore) { o.CSRF.Header = "bad header" },
		"resolver and store": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.ResolveAuthRequests = resolve
			o.EncryptedCookies = encrypted
			o.Sessions = nil
		},
		"two session stores": func(o *bff.Options, s *bff.MemorySessionStore) { o.SharedSessions = s },
		"cookies without uses": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Sessions = nil
			o.EncryptedCookies = &bff.EncryptedCookieOptions{Keys: keys}
		},
		"cookies and sessions":      func(o *bff.Options, _ *bff.MemorySessionStore) { o.EncryptedCookies = encrypted },
		"no clock":                  func(o *bff.Options, _ *bff.MemorySessionStore) { o.Clock = nil },
		"no session store":          func(o *bff.Options, _ *bff.MemorySessionStore) { o.Sessions = nil },
		"request outlives a cookie": func(o *bff.Options, _ *bff.MemorySessionStore) { o.Client = longLived },
		"http origin":               func(o *bff.Options, _ *bff.MemorySessionStore) { o.Origin = "http://app.example" },
		"origin with path":          func(o *bff.Options, _ *bff.MemorySessionStore) { o.Origin = "https://app.example/x" },
		"origin with user":          func(o *bff.Options, _ *bff.MemorySessionStore) { o.Origin = "https://u@app.example" },
		"loopback http not allowed": func(o *bff.Options, _ *bff.MemorySessionStore) { o.Origin = "http://127.0.0.1:8080" },
		"foreign cookie domain":     func(o *bff.Options, _ *bff.MemorySessionStore) { o.Cookie.Domain = "other.example" },
		"invalid SameSite":          func(o *bff.Options, _ *bff.MemorySessionStore) { o.SessionCookieSameSite = 9 },
		"insecure cookies on https": func(o *bff.Options, _ *bff.MemorySessionStore) { o.InsecureLoopbackCookies = true },
		"loopback lookalike host": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Origin, o.AllowLoopbackHTTP, o.InsecureLoopbackCookies = "http://localhost.example", true, true
		},
		"https with loopback opt-in and insecure cookies": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.AllowLoopbackHTTP, o.InsecureLoopbackCookies = true, true
		},
		"insecure cookies with None": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Origin, o.AllowLoopbackHTTP, o.InsecureLoopbackCookies, o.SessionCookieSameSite = "http://localhost:3000", true, true, http.SameSiteNoneMode
		},
		"logout without store": func(o *bff.Options, _ *bff.MemorySessionStore) { o.BackchannelLogout = &bff.BackchannelLogoutOptions{} },
		"logout without issuer": func(o *bff.Options, s *bff.MemorySessionStore) {
			o.Client = noIssuer
			o.BackchannelLogout = &bff.BackchannelLogoutOptions{Store: s}
		},
		"negative logout body limit": func(o *bff.Options, s *bff.MemorySessionStore) {
			o.BackchannelLogout = &bff.BackchannelLogoutOptions{Store: s, MaxBodyBytes: -1}
		},
		"sub-second cookie":          func(o *bff.Options, _ *bff.MemorySessionStore) { o.SessionCookieMaxAge = time.Millisecond },
		"cookie beyond 2^31 seconds": func(o *bff.Options, _ *bff.MemorySessionStore) { o.SessionCookieMaxAge = 1 << 62 },
		"cookie shorter than store":  func(o *bff.Options, _ *bff.MemorySessionStore) { o.SessionCookieMaxAge = time.Minute },
		"invalid return-to limit":    func(o *bff.Options, _ *bff.MemorySessionStore) { o.MaxReturnToLength = &tooLong },
		"off-origin default return":  func(o *bff.Options, _ *bff.MemorySessionStore) { o.DefaultReturnTo = "https://evil.example/" },
		"negative refresh skew":      func(o *bff.Options, _ *bff.MemorySessionStore) { o.RefreshSkew = &negative },
		"http proxy base":            func(o *bff.Options, _ *bff.MemorySessionStore) { o.ProxyBase = "http://api.example" },
		"proxy base with fragment":   func(o *bff.Options, _ *bff.MemorySessionStore) { o.ProxyBase = "https://api.example/#x" },
		"proxy base with user":       func(o *bff.Options, _ *bff.MemorySessionStore) { o.ProxyBase = "https://u@api.example/" },
	}
	for name, change := range cases {
		o, store := optionsFixture(t)
		change(&o, store)
		if _, err := bff.New(o); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestNewAcceptsLocalDevelopmentAndLogoutDefaults(t *testing.T) {
	for name, change := range map[string]func(*bff.Options, *bff.MemorySessionStore){
		"localhost http": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Origin, o.AllowLoopbackHTTP = "http://localhost:3000", true
		},
		"loopback cookies": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Origin, o.AllowLoopbackHTTP, o.InsecureLoopbackCookies = "http://127.0.0.1:3000", true, true
		},
		"localhost cookies": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Origin, o.AllowLoopbackHTTP, o.InsecureLoopbackCookies = "http://localhost:8080", true, true
		},
		"strict SameSite with loopback cookies": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.Origin, o.AllowLoopbackHTTP, o.InsecureLoopbackCookies, o.SessionCookieSameSite = "http://127.0.0.1", true, true, http.SameSiteStrictMode
		},
		"strict SameSite": func(o *bff.Options, _ *bff.MemorySessionStore) { o.SessionCookieSameSite = http.SameSiteStrictMode },
		"back-channel": func(o *bff.Options, s *bff.MemorySessionStore) {
			o.BackchannelLogout = &bff.BackchannelLogoutOptions{Store: s}
		},
		"shared sessions": func(o *bff.Options, s *bff.MemorySessionStore) { o.Sessions, o.SharedSessions = nil, s },
		"resolver": func(o *bff.Options, _ *bff.MemorySessionStore) {
			o.ResolveAuthRequests = func(context.Context, *http.Request) (oauth2.AuthRequestStorage, error) { return nil, nil }
		},
	} {
		o, store := optionsFixture(t)
		change(&o, store)
		if _, err := bff.New(o); err != nil {
			t.Error(name, err)
		}
	}
}

func TestDirectClientRefusesLocalhostHostnameIssuer(t *testing.T) {
	clock := func() time.Time { return time.Unix(100, 0) }
	if _, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: "http://localhost", ClientID: "rp", Clock: clock, AllowLoopbackHTTP: true}); err == nil {
		t.Fatal("outbound issuer accepted localhost hostname")
	}
}
