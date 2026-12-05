//go:build interop

package interop_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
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

// Seed the reference issuer at the public origin seen by the runner so that
// a proof for its token endpoint names the same URL at both implementations.
func TestSharedDPoPResource(t *testing.T) {
	ts := tsServer(t)
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	defer server.Close()
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{IntrospectionEndpoint: ts + "/introspect", Clock: clock, AllowLoopbackHTTP: true, ClientID: "service", ClientSecret: "service-secret"})
	if err != nil {
		t.Fatal(err)
	}
	reader := &oauth2.IntrospectionTokenReader{Client: client, Issuer: server.URL, Lookup: oauth2.ModelLookup{Client: func(ctx context.Context, id string) (oauth2.Client, error) {
		if id != "service" {
			return nil, nil
		}
		return clientID(id), nil
	}}}
	h, err := oauth2.DPoPHandler(reader, clock, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, _ := oauth2.RequestToken(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"client_id": tok.Client.ClientID()})
	}), server.URL, oauth2.NewMemoryDPoPReplayStore(clock))
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle("/__resource", h)
	target, _ := url.Parse(ts)
	proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(target) }}
	mux.Handle("/token", proxy)
	mux.HandleFunc("/__conformance/reset", func(w http.ResponseWriter, r *http.Request) {
		var seed map[string]json.RawMessage
		if err := json.NewDecoder(r.Body).Decode(&seed); err != nil {
			http.Error(w, "invalid seed", 400)
			return
		}
		seed["issuer"], _ = json.Marshal(server.URL)
		data, _ := json.Marshal(seed)
		r.Body = io.NopCloser(bytes.NewReader(data))
		r.ContentLength = int64(len(data))
		proxy.ServeHTTP(w, r)
	})
	cmd := exec.CommandContext(t.Context(), "node", "node_modules/vitest/vitest.mjs", "run", "--project", "suite", "--testNamePattern", `dpop\.resource\.`)
	cmd.Dir = "../../conformance/runner"
	cmd.Env = append(os.Environ(), "CONFORMANCE_TARGET="+server.URL, "CONFORMANCE_LANG=go")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("DPoP resource scenarios: %v\n%s", err, out)
	}
}

func TestSignedTokenFromTypeScript(t *testing.T) {
	origin := tsServer(t)
	seed, err := os.ReadFile("../../conformance/fixtures/seeds/default.json")
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err = json.Unmarshal(seed, &config); err != nil {
		t.Fatal(err)
	}
	config["clients"] = []map[string]any{{"id": "service", "secret": "test-secret", "grant_types": []string{"client_credentials"}, "access_token_format": "jwt", "token_endpoint_auth_method": "client_secret_basic"}}
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	reset, err := http.NewRequestWithContext(t.Context(), "POST", origin+"/__conformance/reset", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	reset.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(reset)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 204 {
		t.Fatalf("reset %d", response.StatusCode)
	}
	clock := func() time.Time { return time.Unix(1767225600, 0) }
	c, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: origin, ClientID: "service", ClientSecret: "test-secret", Clock: clock, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := c.ClientCredentialsToken(t.Context(), "read")
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Issuer: origin, Audience: "service", Clock: clock, AllowLoopbackHTTP: true, Lookup: oauth2.ModelLookup{Client: func(_ context.Context, id string) (oauth2.Client, error) { return clientID(id), nil }}})
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := verifier.GetToken(t.Context(), tok.AccessToken)
	if err != nil || accepted == nil || accepted.Client.ClientID() != "service" || strings.Join(accepted.Scope, " ") != "read" {
		t.Fatalf("reference JWT rejected: %v", err)
	}
}
