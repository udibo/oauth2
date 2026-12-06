package oauth2_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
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

func TestPermissionCheckRequiresBoundAndCompleteReply(t *testing.T) {
	for _, check := range []oauth2.PermissionCheck{
		{Endpoint: "http://example.org", AccessToken: "token", Permissions: []string{"read"}},
		{Endpoint: "https://example.org", Permissions: []string{"read"}},
		{Endpoint: "https://example.org", AccessToken: "token"},
		{Endpoint: "https://example.org", AccessToken: "token", Permissions: []string{""}},
		{Endpoint: "https://example.org", AccessToken: "token", Permissions: []string{"read"}, Resource: &oauth2.CheckResource{Type: "account"}},
	} {
		if r, err := oauth2.CheckPermissions(t.Context(), check); err == nil || r != nil {
			t.Fatal("accepted invalid request", r)
		}
	}
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"subject":"me","resource":null,"results":{"read":true}}`, true},
		{`{"subject":"me","results":{"read":true}}`, true},
		{`{}`, false}, {`[]`, false}, {`{"subject":"me","resource":[]}`, false},
		{`{"subject":"me","resource":null,"results":[]}`, false},
		{`{"subject":"me","resource":{"type":"project","id":"p"},"results":{"read":true}}`, false},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, tc.body) }))
		o := oauth2.PermissionCheck{Endpoint: server.URL, HTTPClient: server.Client(), AccessToken: "token", Permissions: []string{"read"}}
		r, err := oauth2.CheckPermissions(t.Context(), o)
		server.Close()
		if tc.valid != (err == nil && r != nil && r.Resource == nil && r.Results["read"]) || !tc.valid && r != nil {
			t.Error(tc.body, r, err)
		}
		if r, err := oauth2.CheckPermissions(t.Context(), o); err == nil || r != nil {
			t.Error("accepted unavailable endpoint")
		}
	}
}

// Discover permission-check fixtures in the shared catalog. The coverage job
// verifies that every file present in that catalog was replayed.
func TestPermissionCheckVectors(t *testing.T) {
	files, err := filepath.Glob("../conformance/vectors/check-answer*.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		var vectors struct {
			Cases []struct {
				Name        string
				Permissions []string
				Resource    *oauth2.CheckResource
				Answer      json.RawMessage
				Accepted    bool
				Result      *oauth2.PermissionCheckResult
			}
		}
		fixture(t, strings.TrimSuffix(filepath.Base(file), ".json"), &vectors)
		if len(vectors.Cases) == 0 {
			t.Fatal("empty permission check fixture")
		}
		for _, tc := range vectors.Cases {
			t.Run(tc.Name, func(t *testing.T) {
				h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(tc.Answer)
				}))
				defer h.Close()
				got, err := oauth2.CheckPermissions(t.Context(), oauth2.PermissionCheck{Endpoint: h.URL, AccessToken: "credential", HTTPClient: h.Client(), Permissions: tc.Permissions, Resource: tc.Resource})
				if tc.Accepted {
					if err != nil || got == nil || !reflect.DeepEqual(got, tc.Result) {
						t.Fatal("unexpected permission result", got, err)
					}
					return
				}
				var problem *oauth2.Error
				if got != nil || !errors.As(err, &problem) || !problem.IsUpstream() || problem.Code() != "server_error" {
					t.Fatal("expected upstream server_error", err)
				}
			})
		}
	}
}

func TestPermissionCheckAnswerVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name        string
			Permissions []string
			Resource    *oauth2.CheckResource
			Answer      json.RawMessage
			Accepted    bool
			Result      *oauth2.PermissionCheckResult
		}
	}
	fixture(t, "check-answer", &v)
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(c.Answer)
			}))
			defer server.Close()
			r, err := oauth2.CheckPermissions(t.Context(), oauth2.PermissionCheck{Endpoint: server.URL, HTTPClient: server.Client(), AccessToken: "token", Permissions: c.Permissions, Resource: c.Resource})
			if !c.Accepted {
				var e *oauth2.Error
				if r != nil || !errors.As(err, &e) || e.Code() != "server_error" || !e.IsUpstream() {
					t.Fatal(r, err)
				}
				return
			}
			if err != nil || !reflect.DeepEqual(r, c.Result) {
				t.Fatalf("got %+v, %v; want %+v", r, err, c.Result)
			}
		})
	}
}
