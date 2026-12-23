package oauth2_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestResourceHandlersRefuseUnusableSetups(t *testing.T) {
	store, _, now := memoryFixture(t)
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("reached the protected handler") })
	if _, err := oauth2.DPoPHandler(store, now, []string{`bad"scope`}, next, "https://api.example", oauth2.NewMemoryDPoPReplayStore(now)); err == nil {
		t.Error("DPoP handler accepted a malformed required scope")
	}
	if _, err := (oauth2.ScopeRequirement{}).DPoPHandler(store, now, next, "https://api.example", nil); err == nil {
		t.Error("DPoP handler accepted no replay store")
	}
	for _, origin := range []string{"ftp://api.example", "https://api.example/path", "https://api.example?x=1", "https://user@api.example"} {
		if _, err := (oauth2.ScopeRequirement{}).DPoPHandler(store, now, next, origin, oauth2.NewMemoryDPoPReplayStore(now)); err == nil {
			t.Error("DPoP handler accepted origin", origin)
		}
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("bearer handler accepted a missing token reader")
			}
		}()
		oauth2.BearerHandler(nil, now, nil, next)
	}()
}

func TestBearerHandlerRefusesUnusableTokens(t *testing.T) {
	store, sub, now := memoryFixture(t)
	live := now().Add(time.Hour)
	if err := store.Save(t.Context(), oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub, ExpiresAt: &live}, AccessToken: oauth2.MustSecret("access")}); err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	call := func(h http.Handler, credential string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := call(oauth2.BearerHandler(store, now, []string{"read"}, next), "access"); w.Code != 204 {
		t.Fatal("live token refused", w.Code)
	}
	if w := call(oauth2.BearerHandler(store, now, []string{`bad"scope`}, next), "access"); w.Code != 403 || !strings.Contains(w.Header().Get("WWW-Authenticate"), "insufficient_scope") {
		t.Error("malformed required scope", w.Code, w.Header())
	}
	if w := call(oauth2.BearerHandler(store, now, nil, next), oauth2.SecretPlaceholder); w.Code != 401 {
		t.Error("placeholder credential", w.Code, w.Header())
	}
}
