package oauth2_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestRequestHostEndingInADotReachesNoResolver(t *testing.T) {
	resolved := 0
	resolver := oauth2.AuthorizationServerResolver(func(context.Context, *http.Request) (*oauth2.AuthorizationServer, error) {
		resolved++
		return nil, context.Canceled
	})
	resources, err := oauth2.NewResourceServer(oauth2.ResourceServerOptions{
		Clock: time.Now,
		Resolve: func(context.Context, *http.Request) (oauth2.ResourceContext, error) {
			resolved++
			return oauth2.ResourceContext{}, context.Canceled
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	protected := resources.Protect(http.NotFoundHandler())
	bearer := oauth2.BearerHandler(countingReader{&resolved}, time.Now, nil, http.NotFoundHandler())
	for name, handler := range map[string]http.Handler{"authorization server": resolver, "resource server": protected, "bearer handler": bearer} {
		for _, host := range []string{"a.example.", "a.example.:8443"} {
			r := httptest.NewRequest("GET", "/x", nil)
			r.Header.Set("Authorization", "Bearer value")
			r.Host = host
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_request") || resolved != 0 {
				t.Errorf("%s answered %d %s to %q after %d resolutions", name, w.Code, w.Body, host, resolved)
			}
		}
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set("Authorization", "Bearer value")
		handler.ServeHTTP(httptest.NewRecorder(), r)
		if resolved != 1 {
			t.Errorf("%s resolved %d times for an ordinary host", name, resolved)
		}
		resolved = 0
	}
}

type countingReader struct{ calls *int }

func (r countingReader) GetToken(context.Context, string) (*oauth2.Token, error) {
	*r.calls++
	return nil, nil
}

func TestAuthorizationServerRefusesAHostEndingInADot(t *testing.T) {
	clock := func() time.Time { return time.Unix(1, 0) }
	store, err := oauth2.NewMemoryTokenStore(clock, oauth2.ModelLookup{
		Client: func(context.Context, string) (oauth2.Client, error) { return nil, nil },
		User:   func(context.Context, string) (oauth2.User, error) { return nil, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{
		Issuer:            "https://issuer.example",
		Services:          oauth2.ServerServices{Tokens: store, Clients: &browserClients{}, Clock: clock},
		ClientCredentials: &oauth2.ClientCredentialsGrant{},
	})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]int{"issuer.example": 200, "issuer.example.": 400, "issuer.example.:443": 400} {
		r := httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)
		r.Host = host
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != want || strings.Contains(w.Body.String(), "invalid_request") != (want == 400) {
			t.Errorf("%q: %d %s", host, w.Code, w.Body)
		}
	}
}
