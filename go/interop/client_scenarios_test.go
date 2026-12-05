//go:build interop

package interop_test

import (
	"github.com/udibo/oauth2/go/internal/clientharness"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
)

func TestSharedClient(t *testing.T) {
	server := httptest.NewServer(clientharness.New())
	defer server.Close()
	reference := tsServer(t)
	for _, suite := range []struct{ name, pattern string }{
		{"client", `client\.`},
		{"cross", `cross\.(code-flow|dpop)\.`},
	} {
		t.Run(suite.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "node", "node_modules/vitest/vitest.mjs", "run", "--project", suite.name, "--testNamePattern", suite.pattern)
			cmd.Dir = "../../conformance/runner"
			cmd.Env = append(os.Environ(), "CONFORMANCE_CLIENT_TARGET="+server.URL, "CONFORMANCE_TARGET="+reference, "CONFORMANCE_LANG=go")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", suite.name, err, out)
			}
		})
	}
}
