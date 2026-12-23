package oauth2_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/udibo/oauth2/go"
)

func TestNegativeSkewTreatsEveryCredentialAsExpired(t *testing.T) {
	now := time.Unix(1000, 0)
	later := now.Add(time.Hour)
	if !oauth2.StoredExpired(now, &later, -time.Second) || !oauth2.StoredExpired(now, nil, -time.Second) {
		t.Error("stored credential with negative skew")
	}
	if !oauth2.JWTExpired(now, json.RawMessage(`5000`), -time.Second, true) {
		t.Error("JWT with negative skew")
	}
}

func TestCombinedTokenReaderRefusesUnusableOptions(t *testing.T) {
	r := routeReader(func(context.Context, string) (*oauth2.Token, error) { return nil, nil })
	for name, o := range map[string]oauth2.CombinedTokenReaderOptions{
		"no JWT reader":           {Introspection: r},
		"no introspection reader": {JWT: r},
		"empty type list":         {JWT: r, Introspection: r, JWTTypes: []string{}},
		"empty type name":         {JWT: r, Introspection: r, JWTTypes: []string{"application/"}},
	} {
		if got, err := oauth2.NewCombinedTokenReader(o); err == nil || got != nil {
			t.Error(name)
		}
	}
}

func TestCombinedTokenReaderAnswersNothingForOversizedHeadersAndPlaceholders(t *testing.T) {
	calls := 0
	r := routeReader(func(context.Context, string) (*oauth2.Token, error) { calls++; return nil, errors.New("asked") })
	reader, err := oauth2.NewCombinedTokenReader(oauth2.CombinedTokenReaderOptions{JWT: r, Introspection: r})
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"oversized header": strings.Repeat("a", 65537) + ".payload.sig", "placeholder": oauth2.SecretPlaceholder} {
		if tok, err := reader.GetToken(t.Context(), v); tok != nil || err != nil {
			t.Error(name, err)
		}
	}
	if calls != 0 {
		t.Fatalf("%d reader calls", calls)
	}
}

func TestMemoryDiscoveryCacheRefusesInvalidConfiguration(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	for name, build := range map[string]func(){
		"nil clock":         func() { oauth2.NewMemoryDiscoveryCache(nil, time.Hour, 1) },
		"negative TTL":      func() { oauth2.NewMemoryDiscoveryCache(clock, -2*time.Second, 1) },
		"negative capacity": func() { oauth2.NewMemoryDiscoveryCache(clock, time.Hour, -1) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error(name)
				}
			}()
			build()
		}()
	}
}

func TestMemoryDiscoveryCacheEvictsStaleThenOldestEntries(t *testing.T) {
	now := time.Unix(1000, 0)
	cache := oauth2.NewMemoryDiscoveryCache(func() time.Time { return now }, time.Minute, 2)
	loads := map[string]int{}
	resolve := func(issuer string) {
		t.Helper()
		if _, err := cache.Resolve(t.Context(), issuer, func(context.Context) (json.RawMessage, error) {
			loads[issuer]++
			return json.RawMessage(`{"issuer":"` + issuer + `"}`), nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	resolve("https://a.example")
	resolve("https://b.example")
	now = now.Add(2 * time.Minute)
	resolve("https://c.example")
	resolve("https://d.example")
	resolve("https://e.example")
	resolve("https://d.example")
	resolve("https://c.example")
	if loads["https://d.example"] != 1 || loads["https://c.example"] != 2 {
		t.Fatalf("loads %v", loads)
	}
	for name, cache := range map[string]*oauth2.MemoryDiscoveryCache{
		"no capacity": oauth2.NewMemoryDiscoveryCache(func() time.Time { return now }, time.Minute, 0),
		"no TTL":      oauth2.NewMemoryDiscoveryCache(func() time.Time { return now }, 0, 4),
	} {
		count := 0
		for range 2 {
			if _, err := cache.Resolve(t.Context(), "https://a.example", func(context.Context) (json.RawMessage, error) {
				count++
				return json.RawMessage(`{}`), nil
			}); err != nil {
				t.Fatal(err)
			}
		}
		if count != 2 {
			t.Error(name, count)
		}
	}
}

func TestNewErrorRefusesUnusableOptions(t *testing.T) {
	for name, o := range map[string]oauth2.ErrorOptions{
		"status below 400":   {Code: "invalid_request", Status: 302},
		"status above 599":   {Code: "invalid_request", Status: 600},
		"non-string uri ext": {Code: "invalid_request", Extensions: map[string]json.RawMessage{"error_uri": json.RawMessage(`7`)}},
	} {
		if e, err := oauth2.NewError(o); err == nil || e != nil {
			t.Error(name)
		}
	}
	e, err := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_request", Extensions: map[string]json.RawMessage{"error_uri": json.RawMessage(`"https://docs.example/e"`)}})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	if err := e.Write(w, oauth2.ErrorFormat(99)); err == nil || w.Body.Len() != 0 {
		t.Error("unknown format written")
	}
	w = httptest.NewRecorder()
	if err := e.Write(w, oauth2.OAuthFormat); err != nil || !strings.Contains(w.Body.String(), `"error_uri":"https://docs.example/e"`) {
		t.Error(err, w.Body.String())
	}
}

func TestMemoryTokenStoreFamilyAndUserRevocationEdges(t *testing.T) {
	s, sub, now := memoryFixture(t)
	ctx := t.Context()
	if ok, err := s.RevokeFamily(ctx, ""); ok || err != nil {
		t.Error("empty family", ok, err)
	}
	if ok, err := s.RevokeByUser(ctx, ""); ok || err != nil {
		t.Error("empty user", ok, err)
	}
	created := now()
	first := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("a1"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("r1"), FamilyID: "f1", FamilyCreatedAt: &created}}
	if err := s.Save(ctx, first); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.RevokeFamily(ctx, "f1"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	late := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("a2"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("r2"), FamilyID: "f1", FamilyCreatedAt: &created}}
	if err := s.Save(ctx, late); err != nil {
		t.Fatal(err)
	}
	if tok, err := s.GetRefreshToken(ctx, "r2"); tok != nil || err != nil {
		t.Error("refresh token saved into a revoked family is live", err)
	}
	if tok, err := s.GetRevokedRefreshToken(ctx, "r2"); tok == nil || err != nil {
		t.Error("refresh token saved into a revoked family is not recorded as revoked", err)
	}
	third := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret("a3"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("r3"), FamilyID: "f2", FamilyCreatedAt: &created}}
	if err := s.Save(ctx, third); err != nil {
		t.Fatal(err)
	}
	next := third
	next.AccessToken = oauth2.MustSecret("a4")
	next.Refresh = &oauth2.RefreshCredential{Value: oauth2.MustSecret("r4"), FamilyID: "f2", FamilyCreatedAt: &created}
	if ok, err := s.Rotate(ctx, "r3", next); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if ok, err := s.Revoke(ctx, "a4", oauth2.AccessTokenHint); !ok || err != nil {
		t.Fatal(ok, err)
	}
	other := sub
	other.User = applicationUser{"u2", "Other"}
	shared := oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: other}, AccessToken: oauth2.MustSecret("a5"), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret("r5"), FamilyID: "f2", FamilyCreatedAt: &created}}
	if err := s.Save(ctx, shared); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.RevokeByUser(ctx, sub.User.UserID()); !ok || err != nil {
		t.Error("rotated family not revoked through the user", ok, err)
	}
	if tok, _ := s.GetRefreshToken(ctx, "r5"); tok != nil {
		t.Error("refresh token in the user's family survived user revocation")
	}
	if ok, err := s.IsWithinReplayGrace(ctx, "r3", -time.Second); ok || err != nil {
		t.Error("negative grace", ok, err)
	}
}

func TestScopeUnionWithAnAbsentScopeKeepsTheLeft(t *testing.T) {
	left := testScope(t, "read write")
	if got := left.Union(oauth2.Scope{}); got.String() != "read write" {
		t.Fatal(got)
	}
}

func TestSecretTextForms(t *testing.T) {
	s := oauth2.MustSecret("value")
	if s.String() != oauth2.SecretPlaceholder {
		t.Fatal(s.String())
	}
	var got oauth2.Secret
	if err := got.UnmarshalText([]byte("restored")); err != nil || got.Expose() != "restored" {
		t.Fatal(err)
	}
	if err := got.UnmarshalText([]byte(oauth2.SecretPlaceholder)); err == nil || got.Expose() != "restored" {
		t.Fatal("placeholder accepted", err)
	}
}

type mismatchedRegistry struct{ authRegistry }

func (*mismatchedRegistry) LookupClient(context.Context, string) (*oauth2.RegisteredClient, error) {
	return &oauth2.RegisteredClient{Client: registeredClient("other"), Public: true}, nil
}

func TestAuthenticateClientRefusesAmbiguousOrMismatchedCredentials(t *testing.T) {
	ctx := t.Context()
	if _, err := oauth2.AuthenticateClient(ctx, nil, nil, url.Values{"client_id": {"web"}}); err == nil {
		t.Error("nil registry")
	}
	code := func(err error) string {
		var e *oauth2.Error
		if errors.As(err, &e) {
			return e.Code()
		}
		return ""
	}
	basic := oauth2.BasicAuth("web", "secret")
	for name, tc := range map[string]struct {
		header http.Header
		form   url.Values
		want   string
	}{
		"two authorization headers":  {http.Header{"Authorization": {basic, basic}}, url.Values{}, "invalid_request"},
		"repeated client_id":         {nil, url.Values{"client_id": {"web", "web"}}, "invalid_request"},
		"client assertion":           {nil, url.Values{"client_id": {"web"}, "client_assertion": {"x.y.z"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}}, "invalid_client"},
		"form ID differs from basic": {http.Header{"Authorization": {basic}}, url.Values{"client_id": {"spa"}}, "invalid_request"},
	} {
		auth, err := oauth2.AuthenticateClient(ctx, &authRegistry{}, tc.header, tc.form)
		if auth != nil || code(err) != tc.want {
			t.Error(name, err)
		}
	}
	if auth, err := oauth2.AuthenticateClient(ctx, &mismatchedRegistry{}, nil, url.Values{"client_id": {"web"}}); auth != nil || err == nil || code(err) != "" {
		t.Error("registry answered for another client", err)
	}
}

func TestTokenPolicyRefusesUnusableOptions(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	for name, o := range map[string]oauth2.TokenPolicyOptions{
		"nil clock":                {},
		"negative access lifetime": {Clock: clock, AccessLifetime: new(-time.Second)},
		"negative refresh life":    {Clock: clock, RefreshLifetime: new(-time.Second)},
	} {
		if p, err := oauth2.NewDefaultTokenPolicy(o); err == nil || p != nil {
			t.Error(name)
		}
	}
	if v, err := (oauth2.OpaqueTokenGenerator{}).GenerateRefreshToken(t.Context(), oauth2.GrantSubject{Client: registeredClient("app")}); err == nil || v != "" {
		t.Error("refresh token without a user")
	}
}

func TestCheckClientTokenSizesRefusesIncompleteInputs(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := oauth2.NewSigningKeys(jose.JSONWebKey{Key: key, KeyID: "key", Algorithm: "ES256"})
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	full := oauth2.TokenSizeOptions{SigningKeys: keys, Clock: clock, Issuer: "https://issuer.example"}
	client := oauth2.RegisteredClient{Client: registeredClient("app")}
	for name, tc := range map[string]struct {
		client oauth2.RegisteredClient
		o      oauth2.TokenSizeOptions
	}{
		"no clock":       {client, oauth2.TokenSizeOptions{SigningKeys: keys, Issuer: "https://issuer.example"}},
		"no issuer":      {client, oauth2.TokenSizeOptions{SigningKeys: keys, Clock: clock}},
		"no client":      {oauth2.RegisteredClient{}, full},
		"unknown format": {oauth2.RegisteredClient{Client: registeredClient("app"), AccessTokenFormat: "paseto"}, full},
	} {
		if _, err := oauth2.CheckClientTokenSizes(tc.client, tc.o); err == nil {
			t.Error(name)
		}
	}
	jwtClient := oauth2.RegisteredClient{Client: registeredClient("app"), AccessTokenFormat: "jwt"}
	scoped := full
	scoped.Scope = testScope(t, "read write")
	withScope, err := oauth2.CheckClientTokenSizes(jwtClient, scoped)
	if err != nil {
		t.Fatal(err)
	}
	without, err := oauth2.CheckClientTokenSizes(jwtClient, full)
	if err != nil {
		t.Fatal(err)
	}
	if withScope.AccessToken.Bytes <= without.AccessToken.Bytes {
		t.Error("scope claim not measured")
	}
	tight := full
	tight.Budgets = oauth2.TokenBudgets{IDTokenBytes: 64}
	_, err = oauth2.CheckClientTokenSizes(client, tight)
	var size *oauth2.TokenSizeError
	if !errors.As(err, &size) || !strings.Contains(size.Error(), "exceeds its 64 byte budget") {
		t.Fatal(err)
	}
}

func TestMemoryAuthRequestStorageRefusesUnusableSetups(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	for name, build := range map[string]func() (*oauth2.MemoryAuthRequestStorage, error){
		"nil clock":     func() (*oauth2.MemoryAuthRequestStorage, error) { return oauth2.NewMemoryAuthRequestStorage(nil, 1) },
		"zero capacity": func() (*oauth2.MemoryAuthRequestStorage, error) { return oauth2.NewMemoryAuthRequestStorage(clock, 0) },
	} {
		if s, err := build(); err == nil || s != nil {
			t.Error(name)
		}
	}
	s, err := oauth2.NewMemoryAuthRequestStorage(clock, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(t.Context(), "", oauth2.AuthRequestRecord{}); err == nil {
		t.Error("empty key stored")
	}
	for _, age := range []uint64{5, 9} {
		if err := s.Set(t.Context(), "a", oauth2.AuthRequestRecord{MaxAge: oauth2.MaxAgeSeconds(age), CreatedAt: clock().UnixMilli()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Set(t.Context(), "b", oauth2.AuthRequestRecord{CreatedAt: clock().UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(t.Context(), "a")
	if err != nil || got == nil || got.MaxAge != oauth2.MaxAgeSeconds(9) {
		t.Fatal("replacing a key did not keep the newest record within capacity", got, err)
	}
}

func TestStoredAuthRequestRecordRefusesAnInvalidScopeForwardedFlag(t *testing.T) {
	var row oauth2.StoredAuthRequestRecord
	if err := json.Unmarshal([]byte(`{"scopeForwarded":"yes"}`), &row); err == nil {
		t.Fatal("string flag accepted")
	}
	if err := json.Unmarshal([]byte(`{"scopeForwarded":false}`), &row); err != nil || row.ScopeForwarded || !row.ScopeForwardedSet {
		t.Fatal(row, err)
	}
}

func TestAuthorizationFromClaimsDropsAMalformedOrganizationSlug(t *testing.T) {
	a := oauth2.AuthorizationFromClaims(map[string]json.RawMessage{"org_id": json.RawMessage(`"org-1"`), "org_slug": json.RawMessage(`7`)}, oauth2.Scope{})
	if a.Organization == nil || a.Organization.ID != "org-1" || a.Organization.Slug != nil {
		t.Fatal(a.Organization)
	}
}

func TestRequireConditionsDPoPHandlerRefusesAMissingToken(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	reader := routeReader(func(context.Context, string) (*oauth2.Token, error) { return nil, nil })
	h, err := (oauth2.RequireConditions{Roles: []string{"admin"}}).DPoPHandler(reader, clock, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("reached the protected handler")
	}), "https://api.example", oauth2.NewMemoryDPoPReplayStore(clock))
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "https://api.example/x", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatal(w.Code)
	}
}

func TestRedirectPatternRefusesMalformedWildcardHosts(t *testing.T) {
	long := strings.Repeat("a.", 126) + "example.com"
	for name, tc := range map[string]struct {
		raw  string
		rule oauth2.RedirectPatternRule
	}{
		"no parent domain":  {"https://*/cb", oauth2.RedirectPatternParentDomain},
		"name too long":     {"https://*." + long + "/cb", oauth2.RedirectPatternSyntax},
		"invalid character": {"https://*_x.example.com/cb", oauth2.RedirectPatternSyntax},
	} {
		err := oauth2.CheckRedirectURIPattern(tc.raw, oauth2.IsPublicSuffix)
		var v *oauth2.RedirectPatternViolation
		if !errors.As(err, &v) || v.Rule != tc.rule || err.Error() != v.Message || v.Message == "" {
			t.Error(name, err)
		}
	}
}

func TestMemoryDPoPReplayStorePrunesExpiredSpends(t *testing.T) {
	func() {
		defer func() {
			if recover() == nil {
				t.Error("nil clock accepted")
			}
		}()
		oauth2.NewMemoryDPoPReplayStore(nil)
	}()
	now := time.Unix(1000, 0)
	s := oauth2.NewMemoryDPoPReplayStore(func() time.Time { return now })
	for _, key := range []string{"short", "long"} {
		until := now.Add(time.Second)
		if key == "long" {
			until = now.Add(time.Hour)
		}
		if ok, err := s.Spend(t.Context(), key, until); !ok || err != nil {
			t.Fatal(key, ok, err)
		}
	}
	now = now.Add(2 * time.Second)
	if ok, err := s.Spend(t.Context(), "short", now.Add(time.Second)); !ok || err != nil {
		t.Error("expired spend not pruned", ok, err)
	}
	if ok, err := s.Spend(t.Context(), "long", now.Add(time.Second)); ok || err != nil {
		t.Error("live spend pruned", ok, err)
	}
}

func TestRequestLoggerCountsStreamedResponsesAsOK(t *testing.T) {
	for name, respond := range map[string]func(http.ResponseWriter){
		"read from":   func(w http.ResponseWriter) { _, _ = w.(io.ReaderFrom).ReadFrom(strings.NewReader("body")) },
		"flush":       func(w http.ResponseWriter) { w.(http.Flusher).Flush() },
		"flush error": func(w http.ResponseWriter) { _ = http.NewResponseController(w).Flush() },
	} {
		var buf bytes.Buffer
		var mu sync.Mutex
		log := slog.New(slog.NewJSONHandler(lockedWriter{&mu, &buf}, nil))
		srv := httptest.NewServer(oauth2.RequestLogger(log, time.Now, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			respond(w)
		})))
		res, err := srv.Client().Get(srv.URL + "/stream")
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		srv.Close()
		mu.Lock()
		got := buf.String()
		mu.Unlock()
		if res.StatusCode != http.StatusOK || !strings.Contains(got, `"status":200`) {
			t.Error(name, res.StatusCode, got)
		}
	}
}

type lockedWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (l lockedWriter) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(b)
}
