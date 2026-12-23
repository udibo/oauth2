package docs_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func mcpRoutes(keys *http.Client, lookup oauth2.ModelLookup,
	next func(http.ResponseWriter, *http.Request, *oauth2.Token)) (http.Handler, error) {
	const origin = "https://notes.example"
	const resource = origin + "/mcp"
	const issuer = "https://issuer.example"
	const metadata = "/.well-known/oauth-protected-resource/mcp"
	const challenge = `Bearer resource_metadata="` + origin + metadata + `", scope="notes:read"`

	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{
		Issuer: issuer, Audience: resource, Algorithms: []string{"ES256"},
		HTTPClient: keys, Clock: time.Now, Lookup: lookup,
	})
	if err != nil {
		return nil, err
	}
	scope, err := oauth2.NewScope("notes:read")
	if err != nil {
		return nil, err
	}
	server, err := oauth2.NewResourceServer(oauth2.ResourceServerOptions{
		Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
		Clock:    time.Now, Scope: oauth2.ScopeRequirement{Required: scope},
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+metadata, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"resource": resource, "authorization_servers": []string{issuer},
			"scopes_supported": []string{"notes:read"},
		})
	})
	mux.HandleFunc("POST /mcp", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := oauth2.ParseBearerHeader(r.Header.Get("Authorization")); !ok {
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		token, err := server.Authenticate(r.Context(), r)
		if err != nil {
			failure := oauth2.ProtocolError(err)
			switch failure.Code() {
			case "invalid_token", "insufficient_scope":
				w.Header().Set("WWW-Authenticate", challenge+`, error="`+failure.Code()+`"`)
			}
			w.WriteHeader(failure.StatusCode())
			return
		}
		next(w, r, token)
	})
	return mux, nil
}

func Example_mcpResource() {
	const issuer = "https://issuer.example"
	const origin = "https://notes.example"
	const resource = origin + "/mcp"
	const metadata = origin + "/.well-known/oauth-protected-resource/mcp"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	provider, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(provider.AddUser(ctx, tenant.User{ID: "42", Username: "ada"}))
	must(provider.AddClient(ctx, tenant.Client{ID: "notes", AccessTokenFormat: "jwt", Audience: resource}))
	must(provider.AddClient(ctx, tenant.Client{ID: "other", AccessTokenFormat: "jwt", Audience: origin}))

	count := 0
	routes, err := mcpRoutes(provider.HTTPClient(), oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) { return serviceClient(id), nil },
		User:   func(_ context.Context, id string) (oauth2.User, error) { return tenant.User{ID: id}, nil },
	}, func(w http.ResponseWriter, r *http.Request, t *oauth2.Token) {
		if t.Client.ClientID() != "notes" || t.User == nil || t.User.UserID() != "42" {
			panic("unexpected caller")
		}
		count++
		w.WriteHeader(http.StatusNoContent)
	})
	must(err)
	post := func(id, permission string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, resource, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		if id != "" {
			scope, err := oauth2.NewScope(permission)
			must(err)
			access, err := provider.IssueAccessToken(ctx, tenant.TokenRequest{ClientID: id, UserID: "42", Scope: scope})
			must(err)
			req.Header.Set("Authorization", "Bearer "+access)
		}
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, req)
		return w
	}
	check := func(w *httptest.ResponseRecorder, code string) {
		header := w.Header().Get("WWW-Authenticate")
		if !strings.HasPrefix(header, "Bearer ") ||
			!strings.Contains(header, `resource_metadata="`+metadata+`"`) ||
			!strings.Contains(header, `scope="notes:read"`) {
			panic("bad challenge")
		}
		if code != "" && !strings.Contains(header, "error=\""+code+"\"") {
			panic("missing authorization error")
		}
	}
	first := post("", "")
	check(first, "")
	fmt.Println(first.Code, "challenge")

	response := httptest.NewRecorder()
	routes.ServeHTTP(response, httptest.NewRequest(http.MethodGet, metadata, nil))
	if response.Header().Get("Content-Type") != "application/json" {
		panic("expected JSON")
	}
	var document struct {
		Resource string   `json:"resource"`
		Issuers  []string `json:"authorization_servers"`
		Scopes   []string `json:"scopes_supported"`
	}
	must(json.Unmarshal(response.Body.Bytes(), &document))
	if document.Resource != resource || !slices.Equal(document.Issuers, []string{issuer}) ||
		!slices.Equal(document.Scopes, []string{"notes:read"}) {
		panic("wrong resource metadata")
	}
	fmt.Println(response.Code, resource)
	wrong := post("other", "notes:read")
	check(wrong, "invalid_token")
	fmt.Println(wrong.Code, "invalid_token")
	insufficient := post("notes", "notes:write")
	check(insufficient, "insufficient_scope")
	fmt.Println(insufficient.Code, "insufficient_scope")
	allowed := post("notes", "notes:read")
	fmt.Println(allowed.Code, "handler calls", count)

	// Output:
	// 401 challenge
	// 200 https://notes.example/mcp
	// 401 invalid_token
	// 403 insufficient_scope
	// 204 handler calls 1
}
