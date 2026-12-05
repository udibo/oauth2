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
	run(t, "suite", ".", s.URL, "")
	run(t, "cross", `cross\.`, s.URL, tsHarness(t, "conformance/client-harness.ts"))
}
