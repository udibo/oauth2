//go:build interop

package interop_test

import (
	"github.com/udibo/oauth2/go/internal/serverharness"
	"net/http/httptest"
	"testing"
)

func sharedGoAuthorizationServer(t *testing.T, run scenarioRun) {
	h := &serverharness.Handler{}
	s := httptest.NewUnstartedServer(h)
	h.Origin = "http://" + s.Listener.Addr().String()
	s.Start()
	defer s.Close()
	pattern := `(jwt-access-token\.opaque\.default|client-credentials\.|errors\.token\.|dpop\.(token|resource|proof|nonce|client)\.|introspection\.|revocation\.(access-token\.|unknown-token\.|auth\.))`
	run(t, "suite", pattern, s.URL, "")
}
