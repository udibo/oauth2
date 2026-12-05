//go:build interop

package interop_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type userID string

func (u userID) UserID() string { return string(u) }

// The Go handler owns every resource decision. The reference authorization
// server owns the seed, code exchange and introspection for the shared suite.
func TestSharedBearerScenarios(t *testing.T) {
	issuer := tsServer(t)
	target, err := url.Parse(issuer)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: issuer, Clock: clock, ClientID: "service", ClientSecret: "service-secret", AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	reader := &oauth2.IntrospectionTokenReader{Client: client, Issuer: issuer, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) {
			if id != "web-app" {
				return nil, nil
			}
			return clientID(id), nil
		},
		User: func(_ context.Context, id string) (oauth2.User, error) {
			if id != "user-alice" {
				return nil, nil
			}
			return userID(id), nil
		},
	}}
	mux := http.NewServeMux()
	mux.Handle("/__resource", oauth2.BearerHandler(reader, clock, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := oauth2.RequestToken(r.Context())
		sub, err := token.Subject()
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": sub, "client_id": token.Client.ClientID(), "scope": strings.Join(token.Scope, " ")})
	})))
	proxy := &httputil.ReverseProxy{Rewrite: func(req *httputil.ProxyRequest) { req.SetURL(target) }}
	for _, path := range []string{"/__conformance/reset", "/authorize", "/token"} {
		mux.Handle(path, proxy)
	}
	server := httptest.NewServer(mux)
	defer server.Close()
	cmd := exec.CommandContext(t.Context(), "node", "node_modules/vitest/vitest.mjs", "run", "--project", "suite", "--testNamePattern", `resource\.bearer\.`)
	cmd.Dir = "../../conformance/runner"
	cmd.Env = append(os.Environ(), "CONFORMANCE_TARGET="+server.URL, "CONFORMANCE_LANG=go")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shared resource suite: %v\n%s", err, out)
	}
}
