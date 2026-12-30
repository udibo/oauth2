package oauth2_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestPermissionCheckRefusal(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "12")
		w.WriteHeader(429)
		_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
	}))
	defer server.Close()
	_, err := oauth2.CheckPermissions(t.Context(), oauth2.PermissionCheck{Endpoint: server.URL, AccessToken: oauth2.MustSecret("fixture"), Permissions: []string{"read"}, HTTPClient: server.Client()})
	var failure *oauth2.Error
	if !errors.As(err, &failure) || failure.UpstreamStatus() != 429 || failure.UpstreamCode() != "rate_limited" {
		t.Fatal(err)
	}
	if delay, ok := failure.RetryAfterSeconds(); !ok || delay != 12 {
		t.Fatal(delay, ok)
	}
}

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
	o := oauth2.PermissionCheck{Endpoint: server.URL, AccessToken: oauth2.MustSecret("credential"), Permissions: []string{"read", "write"}, Resource: &oauth2.CheckResource{Type: "organization", ID: "one"}, HTTPClient: server.Client()}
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
		{Endpoint: "http://example.org", AllowLoopbackHTTP: true, AccessToken: oauth2.MustSecret("token"), Permissions: []string{"read"}},
		{Endpoint: "https://example.org", Permissions: []string{"read"}},
		{Endpoint: "https://example.org", AccessToken: oauth2.MustSecret("token")},
		{Endpoint: "https://example.org", AccessToken: oauth2.MustSecret("token"), Permissions: []string{""}},
		{Endpoint: "https://example.org", AccessToken: oauth2.MustSecret("token"), Permissions: []string{"read"}, Resource: &oauth2.CheckResource{Type: "account"}},
	} {
		if r, err := oauth2.CheckPermissions(t.Context(), check); err == nil || r != nil {
			t.Fatal("accepted invalid request", r)
		}
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	o := oauth2.PermissionCheck{Endpoint: server.URL, HTTPClient: server.Client(), AccessToken: oauth2.MustSecret("token"), Permissions: []string{"read"}}
	server.Close()
	if r, err := oauth2.CheckPermissions(t.Context(), o); err == nil || r != nil {
		t.Error("accepted unavailable endpoint")
	}
}

func TestPermissionCheckReachesALoopbackHTTPEndpointOnlyWhenAllowed(t *testing.T) {
	asked := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = io.WriteString(w, `{"subject":"me","results":{"read":true}}`)
	}))
	defer server.Close()
	check := oauth2.PermissionCheck{Endpoint: server.URL, AccessToken: oauth2.MustSecret("token"), Permissions: []string{"read"}}
	if result, err := oauth2.CheckPermissions(t.Context(), check); err == nil || result != nil || asked != 0 {
		t.Fatal("sent a token over HTTP by default", result, asked)
	}
	check.AllowLoopbackHTTP = true
	result, err := oauth2.CheckPermissions(t.Context(), check)
	if err != nil || !result.Results["read"] {
		t.Fatal(result, err)
	}
}

func TestPermissionCheckAnswerVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name        string
			Rule        string
			Permissions []string
			Resource    *oauth2.CheckResource
			Answer      json.RawMessage
			Accepted    bool
			Result      *oauth2.PermissionCheckResult
		}
	}
	fixture(t, "check-answer", &v)
	if len(v.Cases) == 0 {
		t.Fatal("empty permission check fixture")
	}
	var spec struct{ Rules []struct{ ID string } }
	loadSpec(t, "check.yaml", &spec)
	rules := map[string]bool{}
	for _, r := range spec.Rules {
		rules[r.ID] = true
	}
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if !rules[c.Rule] {
				t.Fatalf("rule %q is not in spec/check.yaml", c.Rule)
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(c.Answer)
			}))
			defer server.Close()
			r, err := oauth2.CheckPermissions(t.Context(), oauth2.PermissionCheck{Endpoint: server.URL, HTTPClient: server.Client(), AccessToken: oauth2.MustSecret("token"), Permissions: c.Permissions, Resource: c.Resource})
			if !c.Accepted {
				var e *oauth2.Error
				if r != nil || !errors.As(err, &e) || e.Code() != "server_error" || !e.IsUpstream() {
					t.Fatal(r, err)
				}
				return
			}
			if err != nil || r == nil || !reflect.DeepEqual(r, c.Result) {
				t.Fatalf("got %+v, %v; want %+v", r, err, c.Result)
			}
		})
	}
}
