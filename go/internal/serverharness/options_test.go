package serverharness

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const optionClients = `"users":[{"id":"u","username":"reader"}],"clients":[{"id":"machine","secret":"key","grant_types":["client_credentials"]}]`

func TestUnknownSeedOptionsAreRefused(t *testing.T) {
	h := &Handler{Origin: "https://issuer.test"}
	for _, tc := range []struct {
		options string
		status  int
	}{
		{`{}`, 204},
		{`{"require_pkce":false,"access_token_lifetime":60,"refresh_token_lifetime":600}`, 204},
		{`{"introspection_clients":["machine"]}`, 400},
		{`{"device_code_interval":5}`, 400},
		{`{"refresh_token_rotation":false}`, 400},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/__conformance/reset", strings.NewReader(`{`+optionClients+`,"options":`+tc.options+`}`)))
		if w.Code != tc.status {
			t.Errorf("%s: %d %s", tc.options, w.Code, w.Body)
		}
	}
}

func TestAccessTokenLifetimeOptionSetsExpiresIn(t *testing.T) {
	h := &Handler{Origin: "https://issuer.test"}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/__conformance/reset", strings.NewReader(`{`+optionClients+`,"options":{"access_token_lifetime":60}}`)))
	if w.Code != 204 {
		t.Fatal(w.Code, w.Body)
	}
	req := httptest.NewRequest("POST", "/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("machine", "key")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	var issued struct {
		ExpiresIn int `json:"expires_in"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || issued.ExpiresIn != 60 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
