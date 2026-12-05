//go:build interop

package interop_test

import (
	"net/http/httptest"
	"testing"

	"github.com/udibo/oauth2/go/internal/bffharness"
)

func sharedBFF(t *testing.T, run scenarioRun) {
	s := httptest.NewUnstartedServer(nil)
	s.Config.Handler = bffharness.New("http://" + s.Listener.Addr().String())
	s.Start()
	defer s.Close()
	run(t, "bff", `bff\.`, s.URL, "")
}
