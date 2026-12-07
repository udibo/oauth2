package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/udibo/oauth2/go"
	"go.yaml.in/yaml/v3"
)

func TestScopeValues(t *testing.T) {
	original := []string{"repo", "read", "repo"}
	s, err := oauth2.NewScope(original...)
	if err != nil {
		t.Fatal(err)
	}
	original[0] = "changed"
	s.Tokens()[0] = "also-changed"
	other := testScope(t, "read other")
	if s.Len() != 2 || s.String() != "repo read" || !s.Has("repo") || s.Has("Repo") || !s.Equal(testScope(t, "read repo")) ||
		!s.Contains(testScope(t, "read")) || s.Contains(other) || s.Union(other).String() != "repo read other" || s.Intersection(other).String() != "read" {
		t.Fatal("unexpected scope membership, order or equality")
	}
	if s.String() != "repo read" || other.String() != "read other" {
		t.Fatal("set operation modified an operand")
	}
	var absent oauth2.Scope
	empty := testScope(t, "")
	if absent.Present() || !empty.Present() || absent.Equal(empty) || !absent.Union(empty).Equal(empty) || absent.Intersection(s).Present() {
		t.Fatal("lost omitted scope")
	}
	for _, tc := range []struct {
		s    oauth2.Scope
		wire string
	}{{absent, "null"}, {empty, `""`}, {s, `"repo read"`}} {
		b, err := json.Marshal(tc.s)
		if err != nil || string(b) != tc.wire {
			t.Errorf("scope encoding %s %v", b, err)
		}
		var decoded oauth2.Scope
		if err := json.Unmarshal(b, &decoded); err != nil || !decoded.Equal(tc.s) {
			t.Errorf("scope decoding %v", err)
		}
	}
	if err := json.Unmarshal([]byte(`"bad  scope"`), &s); err == nil || s.String() != "repo read" {
		t.Fatal("invalid wire value changed scope")
	}
}

type expandedScopePolicy struct {
	oauth2.TokenPolicy
	implied oauth2.Scope
}

func (p expandedScopePolicy) AcceptedScope(_ context.Context, s oauth2.GrantSubject) (oauth2.ScopeDecision, error) {
	return oauth2.ScopeDecision{Kind: oauth2.GrantScope, Scope: s.Scope.Union(p.implied)}, nil
}

func TestScopeIssuanceAndResourcePolicy(t *testing.T) {
	store, sub, now := memoryFixture(t)
	base, err := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
	if err != nil {
		t.Fatal(err)
	}
	client := &oauth2.AuthenticatedClient{Method: oauth2.AuthClientSecretBasic, Registration: &oauth2.RegisteredClient{Client: sub.Client}}
	svc := oauth2.ServerServices{Policy: expandedScopePolicy{base, testScope(t, "repo:read")}, Generator: oauth2.OpaqueTokenGenerator{}, Tokens: store}
	issued, err := (oauth2.ClientCredentialsGrant{}).Exchange(t.Context(), svc, client, oauth2.GrantRequest{Form: url.Values{"scope": {"repo"}}})
	if err != nil || issued == nil || issued.Scope.String() != "repo repo:read" {
		t.Fatal("issuer lost policy scopes", err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	calls := 0
	requirement := oauth2.ScopeRequirement{Required: testScope(t, "repo:write"), Satisfies: func(granted, required oauth2.Scope) bool {
		calls++
		return granted.Has("repo") && required.Has("repo:write")
	}}
	hierarchy := requirement.BearerHandler(store, now, next)
	exact := oauth2.BearerHandler(store, now, []string{"repo:write"}, next)
	for _, tc := range []struct {
		h     http.Handler
		value string
		code  int
	}{{exact, issued.AccessToken.Expose(), 403}, {hierarchy, issued.AccessToken.Expose(), 204}, {hierarchy, "unknown", 401}} {
		r := httptest.NewRequest("GET", "https://resource.example/", nil)
		r.Header.Set("Authorization", "Bearer "+tc.value)
		w := httptest.NewRecorder()
		tc.h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Fatalf("resource returned %d, want %d", w.Code, tc.code)
		}
	}
	if calls != 1 {
		t.Fatal("scope hook ran for an unverified token")
	}
}

func TestClientPreservesOmittedAndEmptyScope(t *testing.T) {
	forms := make(chan url.Values, 3)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form", 400)
			return
		}
		forms <- r.PostForm
		reply := map[string]string{"access_token": "a", "token_type": "Bearer"}
		if r.PostForm.Has("scope") {
			reply["scope"] = r.PostForm.Get("scope")
		}
		_ = json.NewEncoder(w).Encode(reply)
	}))
	defer server.Close()
	c := directFor(t, server.URL)
	for _, s := range []oauth2.Scope{{}, testScope(t, ""), testScope(t, "write read write")} {
		got, err := c.ClientCredentialsToken(t.Context(), s)
		if err != nil {
			t.Fatal(err)
		}
		form := <-forms
		if form.Has("scope") != s.Present() || form.Get("scope") != s.String() || !got.Scope.Equal(s) {
			t.Fatal("scope changed on the wire")
		}
	}
}

func TestScopeSpec(t *testing.T) {
	body, err := readSpecFile(t, "scope.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Cases []struct {
			Granted   *string
			Required  *string
			Predicate string
			Satisfied *bool
		}
	}
	if err := yaml.Unmarshal(body, &spec); err != nil || len(spec.Cases) == 0 {
		t.Fatal("scope specification", err)
	}
	for i, tc := range spec.Cases {
		t.Run(fmt.Sprintf("%d-%s", i, tc.Predicate), func(t *testing.T) {
			if tc.Required == nil || tc.Satisfied == nil {
				t.Fatal("scope case lacks a required field")
			}
			var grant oauth2.Scope
			if tc.Granted != nil {
				grant = testScope(t, *tc.Granted)
			}
			required := testScope(t, *tc.Required)
			calls := 0
			cond := oauth2.ScopeRequirement{Required: required}
			switch tc.Predicate {
			case "containment":
			case "always":
				cond.Satisfies = func(got, want oauth2.Scope) bool {
					calls++
					if !got.Equal(grant) || !want.Equal(required) {
						t.Fatal("unexpected predicate operands")
					}
					return true
				}
			default:
				t.Fatalf("unknown scope predicate %q", tc.Predicate)
			}
			_, sub, clock := memoryFixture(t)
			sub.Scope = grant
			reader := routeReader(func(context.Context, string) (*oauth2.Token, error) {
				return &oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}}, nil
			})
			server, err := oauth2.NewResourceServer(oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Tokens: reader}, Clock: clock, Scope: cond})
			if err != nil {
				t.Fatal(err)
			}
			h := server.Protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
			req := httptest.NewRequest(http.MethodGet, "/resource", nil)
			req.Header.Set("Authorization", "Bearer credential")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			status := http.StatusForbidden
			if *tc.Satisfied {
				status = http.StatusNoContent
			}
			wantCalls := 0
			if tc.Predicate == "always" && required.Len() != 0 && grant.Len() != 0 {
				wantCalls = 1
			}
			if w.Code != status || calls != wantCalls {
				t.Fatalf("status %d, predicate calls %d; want %d and %d", w.Code, calls, status, wantCalls)
			}
			token, _ := reader.GetToken(t.Context(), "credential")
			if server.HasScope(token, required) != *tc.Satisfied || calls != 2*wantCalls || server.HasScope(nil, required) {
				t.Fatal("resource handler and explicit scope checks differ")
			}
		})
	}
}

func TestScopeSyntaxBoundaryAndDifference(t *testing.T) {
	const invalid = "read  write"
	_, err := oauth2.ParseScope(invalid)
	var protocol *oauth2.Error
	if !errors.Is(err, oauth2.ErrScopeSyntax) || errors.As(err, &protocol) {
		t.Fatal("parse error must be a plain syntax error")
	}
	var stored oauth2.Scope
	err = json.Unmarshal([]byte(`"read  write"`), &stored)
	if !errors.Is(err, oauth2.ErrScopeSyntax) || oauth2.ProtocolError(err).Code() != "server_error" {
		t.Fatal("corrupt stored scope reached the request error boundary", err)
	}
	request := oauth2.GrantRequest{Form: url.Values{"scope": {invalid}}}
	if _, err := request.RequestedScope(); !errors.As(err, &protocol) || protocol.Code() != "invalid_scope" {
		t.Fatal("invalid scope request", err)
	}
	left, right := testScope(t, "write read email"), testScope(t, "read phone")
	if got := left.Difference(right); got.String() != "write email" || left.String() != "write read email" || right.String() != "read phone" {
		t.Fatal("incorrect ordered difference")
	}
	var omitted oauth2.Scope
	if omitted.Difference(left).Present() || !left.Difference(omitted).Equal(left) || !left.Difference(left).Equal(testScope(t, "")) {
		t.Fatal("incorrect presence after difference")
	}
}
