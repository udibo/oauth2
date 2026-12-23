package bff_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAttachTokenAddsTheSessionCredentialForSameOriginRequests(t *testing.T) {
	h := tokenIssuingHandler(t, nil)
	session := sessionCookieFrom(completeLogin(t, h))
	if session == nil {
		t.Fatal("login did not create a session")
	}
	var seen *http.Request
	attached := h.AttachToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r
		w.WriteHeader(204)
	}))
	call := func(method, target string, change func(*http.Request)) *httptest.ResponseRecorder {
		t.Helper()
		seen = nil
		r := httptest.NewRequest(method, target, nil)
		if change != nil {
			change(r)
		}
		w := httptest.NewRecorder()
		attached.ServeHTTP(w, r)
		return w
	}
	withSession := func(r *http.Request) {
		r.AddCookie(session)
		r.Header.Set("X-CSRF", "1")
	}

	if w := call("GET", browserOrigin+"/api/items", withSession); w.Code != 204 || seen == nil || seen.Header.Get("Authorization") != "Bearer access" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("session credential not attached", w.Code, seen)
	}
	if w := call("GET", browserOrigin+"/api/items", func(r *http.Request) {
		withSession(r)
		r.Header.Set("Authorization", "Bearer explicit")
	}); w.Code != 204 || seen.Header.Get("Authorization") != "Bearer explicit" {
		t.Fatal("explicit credential replaced", w.Code)
	}
	if w := call("GET", browserOrigin+"/api/items", nil); w.Code != 204 || seen.Header.Get("Authorization") != "" {
		t.Fatal("request without a session gained a credential", w.Code)
	}
	if w := call("GET", browserOrigin+"/api/items", func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: session.Name, Value: "unknown-session"})
		r.Header.Set("X-CSRF", "1")
	}); w.Code != 204 || seen.Header.Get("Authorization") != "" {
		t.Fatal("unknown session gained a credential", w.Code)
	}
	if w := call("GET", "https://elsewhere.example/api/items", withSession); w.Code != 400 || seen != nil {
		t.Fatal("foreign host reached the handler", w.Code)
	}
	if w := call("GET", browserOrigin+"/api/items", func(r *http.Request) { r.AddCookie(session) }); w.Code != 403 || seen != nil {
		t.Fatal("request without the CSRF header reached the handler", w.Code)
	}
	if w := call("POST", browserOrigin+"/api/items", withSession); w.Code != 403 || seen != nil {
		t.Fatal("cross-origin write reached the handler", w.Code)
	}

	defer func() {
		if recover() == nil {
			t.Fatal("nil downstream handler accepted")
		}
	}()
	h.AttachToken(nil)
}
