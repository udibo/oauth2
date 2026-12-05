//go:build interop

package interop_test

import (
	"github.com/udibo/oauth2/go/internal/clientharness"
	"net/http/httptest"
	"testing"
)

func sharedClient(t *testing.T, run scenarioRun) {
	server := httptest.NewServer(clientharness.New())
	defer server.Close()
	reference := tsServer(t)
	run(t, "client", `client\.`, reference, server.URL)
	run(t, "cross", `cross\.`, reference, server.URL)
}
