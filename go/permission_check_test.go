package oauth2_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestPermissionCheck(t *testing.T) {
	type answer struct {
		status int
		body   string
	}
	var response answer
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Authorization") != "Bearer credential" {
			t.Error("permission request authentication")
		}
		data, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(data), `"permissions":["read","write"]`) {
			t.Error("permission request body")
		}
		if response.status == 302 {
			w.Header().Set("Location", "https://not-the-endpoint.example/")
		}
		w.WriteHeader(response.status)
		_, _ = io.WriteString(w, response.body)
	}))
	defer server.Close()
	o := oauth2.PermissionCheck{Endpoint: server.URL, AccessToken: "credential", Permissions: []string{"read", "write"}, Resource: &oauth2.CheckResource{Type: "organization", ID: "one"}, HTTPClient: server.Client()}
	response = answer{200, `{"subject":"me","resource":{"type":"organization","id":"one"},"results":{"read":true,"write":false,"admin":true}}`}
	result, err := oauth2.CheckPermissions(t.Context(), o)
	if err != nil || !result.Results["read"] || result.Results["write"] || len(result.Results) != 2 || result.Subject != "me" {
		t.Fatal(result, err)
	}
	for _, tc := range []struct {
		a    answer
		want string
	}{
		{answer{302, ""}, "server_error"}, {answer{404, ""}, "server_error"}, {answer{503, ""}, "temporarily_unavailable"},
		{answer{200, `{"subject":"me","resource":null,"results":{"read":true,"write":true}}`}, "server_error"},
		{answer{200, `{"subject":"me","resource":{"type":"organization","id":"one"},"results":{"read":true,"write":null}}`}, "server_error"},
		{answer{200, strings.Repeat(" ", 65537)}, "server_error"},
	} {
		response = tc.a
		r, err := oauth2.CheckPermissions(t.Context(), o)
		var e *oauth2.Error
		if r != nil || !errors.As(err, &e) || e.Code() != tc.want || !e.IsUpstream() {
			t.Fatal(r, err)
		}
	}
}
