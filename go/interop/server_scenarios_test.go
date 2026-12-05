//go:build interop

package interop_test

import (
	"github.com/udibo/oauth2/go/internal/serverharness"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

func TestSharedGoAuthorizationServer(t *testing.T) {
	h := &serverharness.Handler{}
	s := httptest.NewUnstartedServer(h)
	h.Origin = "http://" + s.Listener.Addr().String()
	s.Start()
	defer s.Close()
	pattern := `(client-credentials\.|errors\.token\.|dpop\.(token|resource|proof|nonce|client)\.|introspection\.|revocation\.(access-token\.|unknown-token\.|auth\.))`
	cmd := exec.CommandContext(t.Context(), "node", "node_modules/vitest/vitest.mjs", "run", "--project", "suite", "--testNamePattern", pattern)
	cmd.Dir = "../../conformance/runner"
	cmd.Env = append(os.Environ(), "CONFORMANCE_TARGET="+s.URL, "CONFORMANCE_LANG=go")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("shared Go server scenarios: %v\n%s", err, out)
	}
}
