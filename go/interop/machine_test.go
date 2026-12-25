//go:build interop

package interop_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type clientID string

func (c clientID) ClientID() string { return string(c) }

func tsHarness(t *testing.T, script string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	cmd := exec.CommandContext(ctx, "node", script, "--exit-with-stdin")
	cmd.Dir = "../../typescript"
	input, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); cancel(); _ = cmd.Wait() })
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	address, ok := strings.CutPrefix(strings.TrimSpace(line), "Listening on ")
	if !ok {
		t.Fatalf("unexpected harness greeting %q", line)
	}
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" {
		t.Fatal("unexpected harness address")
	}
	return address
}

func tsServer(t *testing.T) string {
	t.Helper()
	address := tsHarness(t, "conformance/harness.ts")
	seed, err := os.ReadFile("../../conformance/fixtures/seeds/default.json")
	if err != nil {
		t.Fatal(err)
	}
	resetHarness(t, address, seed)
	return address
}

func resetHarness(t *testing.T, origin string, seed []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, origin+"/__conformance/reset", bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 204 {
		t.Fatalf("harness reset status %d", res.StatusCode)
	}
}

func TestMachineTokenAgainstTypeScript(t *testing.T) {
	origin := tsServer(t)
	now := func() time.Time { return time.Unix(1767225600, 0) }
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{Issuer: origin, ClientID: "service", ClientSecret: oauth2.MustSecret("service-secret"), Clock: now, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	token, err := client.ClientCredentialsToken(t.Context(), testScope(t, "read"))
	if err != nil {
		t.Fatal(err)
	}
	if token.AccessToken.Expose() == "" || token.ExpiresAt == nil || !token.ExpiresAt.After(now()) {
		t.Fatal("invalid machine token")
	}
	reader := &oauth2.IntrospectionTokenReader{Client: client, Issuer: origin, Lookup: oauth2.ModelLookup{Client: func(ctx context.Context, id string) (oauth2.Client, error) {
		if id != "service" {
			return nil, nil
		}
		return clientID(id), nil
	}}}
	local := httptest.NewServer(oauth2.BearerHandler(reader, now, []string{"read"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok, ok := oauth2.RequestToken(r.Context())
		if !ok {
			t.Error("missing authenticated request token")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"client_id": tok.Client.ClientID(), "scope": tok.Scope.String()})
	})))
	defer local.Close()
	for _, endpoint := range []string{origin + "/__resource", local.URL} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, endpoint, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token.AccessToken.Expose())
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body struct {
			ClientID string `json:"client_id"`
			Scope    string
		}
		err = json.NewDecoder(res.Body).Decode(&body)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || body.ClientID != "service" || body.Scope != "read" {
			t.Fatalf("resource status %d, response %v, decode %v", res.StatusCode, body, err)
		}
	}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, local.URL, nil)
	req.Header.Set("Authorization", "Bearer invalid")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("invalid token status %d", res.StatusCode)
	}
}

func testScope(t *testing.T, value string) oauth2.Scope {
	t.Helper()
	scope, err := oauth2.ParseScope(value)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}
