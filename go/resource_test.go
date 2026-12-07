package oauth2_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func directFor(t *testing.T, endpoint string) *oauth2.DirectClient {
	t.Helper()
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{TokenEndpoint: endpoint, IntrospectionEndpoint: endpoint,
		ClientID: "service", ClientSecret: oauth2.MustSecret("secret"), Clock: func() time.Time { return time.Unix(1000, 0) }, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestClientCredentialBoundary(t *testing.T) {
	var forwarded atomic.Bool
	dest := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { forwarded.Store(true) }))
	defer dest.Close()
	for name, respond := range map[string]http.HandlerFunc{
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, dest.URL, http.StatusTemporaryRedirect)
		},
		"oversized": func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, strings.Repeat(" ", 65537)) },
		"repeated member": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"access_token":"x","token_type":"bearer","token_type":"bearer"}`)
		},
		"bound credential": func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"access_token":"x","token_type":"DPoP"}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(respond)
			defer srv.Close()
			if _, err := directFor(t, srv.URL).ClientCredentialsToken(t.Context(), testScope(t, "read")); err == nil {
				t.Fatal("unexpected token")
			}
		})
	}
	if forwarded.Load() {
		t.Fatal("followed credential redirect")
	}
	for _, endpoint := range []string{"http://example.com/token", "https://user@example.com", "https://example.com/#fragment"} {
		if _, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{ClientID: "service", TokenEndpoint: endpoint, Clock: time.Now, AllowLoopbackHTTP: true}); err == nil {
			t.Errorf("accepted invalid URL %s", endpoint)
		}
	}
}

func TestIntrospectionBoundary(t *testing.T) {
	clock := func() time.Time { return time.Unix(1000, 0) }
	for _, test := range []struct {
		name, field string
		value       any
		status      int
	}{
		{"valid", "", "", 200}, {"audience list", "aud", []string{"other", "resource"}, 200},
		{"inactive", "active", false, 401}, {"active string", "active", "true", 401}, {"refresh", "token_type", "refresh_token", 401},
		{"expires now", "exp", 1000, 401}, {"future", "nbf", 1001, 401}, {"invalid expiry", "exp", "soon", 401},
		{"unexpected issuer", "iss", "other", 401}, {"wrong audience", "aud", "other", 401}, {"null audience member", "aud", []any{nil, "resource"}, 401},
		{"unknown client", "client_id", "other", 401}, {"unknown user", "sub", "other", 401}, {"malformed actor", "act", map[string]string{}, 401},
		{"malformed confirmation", "cnf", map[string]string{}, 401}, {"bound bearer", "cnf", map[string]string{"jkt": "key"}, 401},
		{"unbound DPoP", "token_type", "DPoP", 401}, {"missing scope", "scope", "write", 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			data := map[string]any{"active": true, "token_type": "bearer", "client_id": "service", "sub": "service", "aud": "resource", "iss": "issuer", "scope": "read", "exp": 1001}
			if test.field != "" {
				data[test.field] = test.value
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "POST" || r.Header.Get("Authorization") != oauth2.BasicAuth("service", "secret") || r.PostFormValue("token") != "token" {
					t.Error("unexpected introspection request")
				}
				_ = json.NewEncoder(w).Encode(data)
			}))
			defer srv.Close()
			reader := &oauth2.IntrospectionTokenReader{Client: directFor(t, srv.URL), Issuer: "issuer", Audience: "resource", Lookup: oauth2.ModelLookup{
				Client: func(ctx context.Context, id string) (oauth2.Client, error) {
					if id == "service" {
						return registeredClient(id), nil
					}
					return nil, nil
				},
			}}
			handler := oauth2.BearerHandler(reader, clock, []string{"read"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, ok := oauth2.RequestToken(r.Context()); !ok {
					t.Error("missing request token")
				}
			}))
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("Authorization", "Bearer token")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatalf("status %d, want %d", w.Code, test.status)
			}
		})
	}
}

func TestAmbiguousBearer(t *testing.T) {
	handler := oauth2.BearerHandler(&oauth2.IntrospectionTokenReader{}, time.Now, nil, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("called protected handler") }))
	for _, tc := range []struct {
		target  string
		headers []string
		status  int
	}{
		{"/", nil, 401}, {"/", []string{"Bearer x", "Bearer y"}, 400}, {"/?access_token=y", []string{"Bearer x"}, 400}, {"/", []string{"Bearer a,b"}, 401}, {"/", []string{"Bearer a=b"}, 401},
	} {
		r := httptest.NewRequest("GET", tc.target, nil)
		r.Header["Authorization"] = tc.headers
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Errorf("status %d, want %d", w.Code, tc.status)
		}
	}
}

func TestIntrospectionProjectionAndLimits(t *testing.T) {
	const body = `{"active":true,"client_id":"service","sub":"person","token_type":"bearer","color":"blue"}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.PostFormValue("token") == "wait" {
			<-r.Context().Done()
			return
		}
		io.WriteString(w, body)
	}))
	defer server.Close()
	reader := oauth2.IntrospectionTokenReader{Client: directFor(t, server.URL), MaxResponseBytes: int64(len(body))}
	reader.Project.Client = func(_ context.Context, data map[string]json.RawMessage) (oauth2.Client, error) {
		if string(data["color"]) != `"blue"` {
			t.Fatal("missing verified application claims")
		}
		data["sub"][1] = 'x'
		return registeredClient("service"), nil
	}
	reader.Project.User = func(_ context.Context, data map[string]json.RawMessage) (oauth2.User, error) {
		if string(data["sub"]) != `"person"` {
			t.Fatal("shared mutable projection claims")
		}
		return projectedSubject("person"), nil
	}
	tok, err := reader.GetToken(t.Context(), "issued")
	if err != nil || tok == nil || tok.User.UserID() != "person" || string(tok.Claims["sub"]) != `"person"` {
		t.Fatal(tok, err)
	}
	reader.Project.User = func(context.Context, map[string]json.RawMessage) (oauth2.User, error) {
		return projectedSubject("wrong-person"), nil
	}
	if tok, err = reader.GetToken(t.Context(), "issued"); err != nil || tok != nil {
		t.Fatal("subject mismatch accepted", tok, err)
	}
	reader.MaxResponseBytes--
	if tok, err = reader.GetToken(t.Context(), "issued"); err == nil || tok != nil {
		t.Fatal("response limit ignored")
	}
	reader.Timeout = 20 * time.Millisecond
	if tok, err = reader.GetToken(t.Context(), "wait"); err == nil || tok != nil {
		t.Fatal("timeout ignored")
	}
}

type projectedSubject string

func (s projectedSubject) UserID() string { return string(s) }
