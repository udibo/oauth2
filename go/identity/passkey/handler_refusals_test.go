package passkey_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go/identity/passkey"
)

func TestHandlerRefusesMalformedRequests(t *testing.T) {
	s := setup(t).s
	if _, err := s.Handler(passkey.HandlerOptions{}); err == nil {
		t.Fatal("handler accepted no callbacks")
	}
	session := passkey.BrowserSession{Binding: "browser", User: passkey.User{ID: "u1", Name: "ada"}}
	var sessionErr error
	sessionCalls := 0
	h, err := s.Handler(passkey.HandlerOptions{
		Session: func(context.Context, *http.Request, bool) (passkey.BrowserSession, error) {
			sessionCalls++
			return session, sessionErr
		},
		Authenticated: func(http.ResponseWriter, *http.Request, passkey.Verification) { t.Error("unexpected sign-in") },
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path, contentType, body string, origins ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for _, o := range origins {
			r.Header.Add("Origin", o)
		}
		if contentType != "" {
			r.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for name, tc := range map[string]struct {
		w    *httptest.ResponseRecorder
		want int
	}{
		"unknown route":     {send("POST", "/elsewhere", "application/json", "{}", origin), 404},
		"GET":               {send("GET", "/register/start", "", "", origin), 405},
		"no origin":         {send("POST", "/register/start", "application/json", "{}"), 403},
		"two origins":       {send("POST", "/register/start", "application/json", "{}", origin, origin), 403},
		"foreign origin":    {send("POST", "/register/start", "application/json", "{}", "https://evil.example"), 403},
		"form body":         {send("POST", "/register/start", "application/x-www-form-urlencoded", "a=b", origin), 415},
		"malformed JSON":    {send("POST", "/register/start", "application/json", "{", origin), 400},
		"trailing JSON":     {send("POST", "/register/start", "application/json", "{} {}", origin), 400},
		"unknown ceremony":  {send("POST", "/register/finish", "application/json", `{"ceremonyId":"nope","response":"not an object"}`, origin), 400},
		"unknown assertion": {send("POST", "/authenticate/finish", "application/json", `{"ceremonyId":"nope","response":{}}`, origin), 400},
	} {
		if tc.w.Code != tc.want || tc.w.Header().Get("Cache-Control") != "no-store" && tc.want != 404 {
			t.Error(name, tc.w.Code, tc.w.Body.String())
		}
	}
	before := sessionCalls
	send("POST", "/register/start", "application/json", "{}", "https://evil.example")
	if sessionCalls != before {
		t.Error("untrusted request reached host session")
	}
	if w := send("GET", "/register/start", "", "", origin); w.Header().Get("Allow") != "POST" {
		t.Error("405 without Allow")
	}
	sessionErr = errors.New("session store down")
	if w := send("POST", "/register/start", "application/json", "{}", origin); w.Code != 500 {
		t.Error("session failure", w.Code)
	}
	sessionErr, session = nil, passkey.BrowserSession{Binding: "browser"}
	if w := send("POST", "/register/start", "application/json", "{}", origin); w.Code != 401 {
		t.Error("registration without a signed-in user", w.Code)
	}
	session = passkey.BrowserSession{}
	if w := send("POST", "/authenticate/start", "application/json", "{}", origin); w.Code != 401 {
		t.Error("no browser binding", w.Code)
	}
}
