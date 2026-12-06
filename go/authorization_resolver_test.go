package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest"
)

func TestAuthorizationServerResolver(t *testing.T) {
	servers := make(map[string]*oauth2.AuthorizationServer)
	for _, host := range []string{"a.example", "b.example"} {
		s, err := oauthtest.NewServer(t.Context(), oauthtest.ServerOptions{Issuer: "https://" + host, Clock: func() time.Time { return time.Unix(10, 0) }})
		if err != nil {
			t.Fatal(err)
		}
		servers[host] = s.AuthorizationServer
	}
	var resolves atomic.Int64
	handler := oauth2.AuthorizationServerResolver(func(ctx context.Context, r *http.Request) (*oauth2.AuthorizationServer, error) {
		resolves.Add(1)
		if ctx != r.Context() {
			t.Error("request context changed")
		}
		return servers[r.Host], nil
	})
	var wg sync.WaitGroup
	for i := range 24 {
		host := []string{"a.example", "b.example"}[i%2]
		wg.Go(func() {
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, httptest.NewRequest("GET", "https://"+host+"/.well-known/oauth-authorization-server", nil))
			var doc struct{ Issuer string }
			if err := json.Unmarshal(w.Body.Bytes(), &doc); err != nil || w.Code != 200 || doc.Issuer != "https://"+host {
				t.Error("wrong tenant", w.Code, doc, err)
			}
		})
	}
	wg.Wait()
	if resolves.Load() != 24 {
		t.Fatal("resolver calls", resolves.Load())
	}
	for _, h := range []oauth2.AuthorizationServerResolver{nil, handler, func(context.Context, *http.Request) (*oauth2.AuthorizationServer, error) {
		return servers["a.example"], errors.New("private backend detail")
	}} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "https://unknown.example/token", nil))
		if w.Code != 500 || !strings.Contains(w.Body.String(), "server_error") || strings.Contains(w.Body.String(), "private") || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("resolution failure", w.Result().Status, w.Body.String())
		}
	}
}
