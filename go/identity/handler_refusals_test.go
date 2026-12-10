package identity_test

import (
	"context"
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
	h, err := identity.NewHandler(&passwordAccounts{hasher: identity.PasswordHasher{Iterations: 2}}, identity.HandlerOptions{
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
