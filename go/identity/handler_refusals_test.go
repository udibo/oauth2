package identity_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go/identity"
)

func TestNewHandlerRefusesInvalidOptions(t *testing.T) {
	a := new(passwordAccounts)
	for name, tc := range map[string]struct {
		accounts identity.PasswordAccounts
		o        identity.HandlerOptions
	}{
		"no accounts":          {nil, identity.HandlerOptions{Origin: "https://app.example"}},
		"negative body limit":  {a, identity.HandlerOptions{Origin: "https://app.example", MaxBodyBytes: -1}},
		"origin with a path":   {a, identity.HandlerOptions{Origin: "https://app.example/x"}},
		"origin with userinfo": {a, identity.HandlerOptions{Origin: "https://u@app.example"}},
		"ftp origin":           {a, identity.HandlerOptions{Origin: "ftp://app.example"}},
		"bad allowed origin":   {a, identity.HandlerOptions{Origin: "https://app.example", AllowedOrigins: []string{"https://other.example/"}}},
	} {
		if _, err := identity.NewHandler(tc.accounts, tc.o); err == nil {
			t.Error(name)
		}
	}
}

func TestPasswordRoutesRefuseMalformedRequests(t *testing.T) {
	const origin = "https://identity.example"
	h, err := identity.NewHandler(&passwordAccounts{hasher: identity.PBKDF2PasswordHasher{Iterations: 2}}, identity.HandlerOptions{
		Origin:        origin,
		SessionUserID: func(context.Context, *http.Request) (string, error) { return "", nil },
		Authenticated: func(w http.ResponseWriter, _ *http.Request, _, _ string) { w.WriteHeader(204) },
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path, media, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := send("GET", "/signin", "", ""); w.Code != 405 || w.Header().Get("Allow") != "POST" {
		t.Error("GET", w.Code, w.Header())
	}
	for name, w := range map[string]*httptest.ResponseRecorder{
		"no content type":      send("POST", "/signin", "", "identifier=sam&password=pw"),
		"malformed media type": send("POST", "/signin", "application/;;", "{}"),
		"text body":            send("POST", "/signin", "text/plain", "sam pw"),
		"signup without pw":    send("POST", "/signup", "application/json", `{"display":"Sam"}`),
	} {
		if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_request") {
			t.Error(name, w.Code, w.Body.String())
		}
	}
}

type scriptedAccounts struct {
	passwordAccounts
	verify identity.VerifyEmailResult
}

func (*scriptedAccounts) SignUp(context.Context, string, map[string]json.RawMessage) (string, error) {
	return "", nil
}
func (a *scriptedAccounts) VerifyEmail(context.Context, string, string) (identity.VerifyEmailResult, error) {
	return a.verify, nil
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestAccountRoutesAnswerServerErrorsForInconsistentAccountResults(t *testing.T) {
	const origin = "https://identity.example"
	a := &scriptedAccounts{}
	h, err := identity.NewHandler(a, identity.HandlerOptions{
		Origin:        origin,
		SessionUserID: func(context.Context, *http.Request) (string, error) { return "user", nil },
		Authenticated: func(w http.ResponseWriter, _ *http.Request, _, _ string) { w.WriteHeader(204) },
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := send("/signup", `{"password":"pw"}`); w.Code != 500 {
		t.Error("signup without an account", w.Code, w.Body.String())
	}
	for name, result := range map[string]identity.VerifyEmailResult{
		"success for another user": {Status: identity.VerifyEmailSuccess, UserID: "other"},
		"unknown status":           {Status: "pending"},
	} {
		a.verify = result
		if w := send("/email/verify", `{"token":"t"}`); w.Code != 500 || !strings.Contains(w.Body.String(), "server_error") {
			t.Error(name, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "/signin", failingBody{})
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_request") {
		t.Error("unreadable body", w.Code, w.Body.String())
	}
}

func TestAccountRoutesRefuseAHostEndingInADotBeforeTheRateLimitHook(t *testing.T) {
	const origin = "https://identity.example"
	limited := 0
	h, err := identity.NewHandler(&scriptedAccounts{}, identity.HandlerOptions{
		Origin:        origin,
		SessionUserID: func(context.Context, *http.Request) (string, error) { return "user", nil },
		Authenticated: func(w http.ResponseWriter, _ *http.Request, _, _ string) { w.WriteHeader(204) },
		RateLimit:     func(context.Context, *http.Request) error { limited++; return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	send := func(host string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/signin", strings.NewReader("{}"))
		r.Host = host
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, host := range []string{"identity.example.", "identity.example.:8443"} {
		if w := send(host); w.Code != 400 || !strings.Contains(w.Body.String(), "invalid_request") || limited != 0 {
			t.Errorf("%q: %d %s after %d hook calls", host, w.Code, w.Body, limited)
		}
	}
	if send("identity.example"); limited != 1 {
		t.Errorf("an ordinary host reached the hook %d times", limited)
	}
}
