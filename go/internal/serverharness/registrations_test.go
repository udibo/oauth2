package serverharness

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestClientOwnerIntrospection(t *testing.T) {
	h := &Handler{Origin: "https://issuer.test"}
	reset := httptest.NewRecorder()
	h.ServeHTTP(reset, httptest.NewRequest("POST", "/__conformance/reset", strings.NewReader(`{
		"users":[{"id":"u","username":"reader"}],
		"clients":[{"id":"machine","secret":"key","grant_types":["client_credentials"]},
		{"id":"owned","secret":"key","owner_user_id":"u","grant_types":["client_credentials"]}]
	}`)))
	if reset.Code != 204 {
		t.Fatalf("reset %d", reset.Code)
	}
	for _, tc := range []struct{ client, subject string }{{"machine", ""}, {"owned", "u"}} {
		t.Run(tc.client, func(t *testing.T) {
			post := func(path string, form url.Values, body any) {
				t.Helper()
				req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.SetBasicAuth(tc.client, "key")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 200 {
					t.Fatalf("%s status %d", path, w.Code)
				}
				if err := json.Unmarshal(w.Body.Bytes(), body); err != nil {
					t.Fatal(err)
				}
			}
			var issued struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			post("/token", url.Values{"grant_type": {"client_credentials"}}, &issued)
			if issued.AccessToken == "" || issued.RefreshToken != "" {
				t.Fatal("expected access-only token")
			}
			var result struct {
				Active   bool
				Sub      *string
				ClientID string `json:"client_id"`
			}
			post("/introspect", url.Values{"token": {issued.AccessToken}}, &result)
			if !result.Active || ((result.Sub == nil) != (tc.subject == "") || result.Sub != nil && *result.Sub != tc.subject) || result.ClientID != tc.client {
				t.Fatalf("introspection %+v", result)
			}
		})
	}
}
