//go:build interop

package interop_test

import (
	"net/http/httptest"
	"testing"

	"github.com/udibo/oauth2/go/internal/identityharness"
)

func sharedIdentity(t *testing.T, run scenarioRun) {
	s := httptest.NewServer(identityharness.New())
	defer s.Close()
	run(t, "identity", `identity\.`, s.URL, "")
}
