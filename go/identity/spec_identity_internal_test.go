package identity

import (
	"maps"
	"slices"
	"testing"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

// goOnlyAccountCodes are mail-flow refusals Go answers as errors where
// TypeScript and Rust return a result status. They go when the shared mail
// scenarios align the flows; the list may only shrink.
var goOnlyAccountCodes = []string{"sign_in_required", "token_consumed", "token_expired", "token_invalid", "wrong_account"}

func TestSpecIdentityErrorCodes(t *testing.T) {
	var spec struct {
		Errors []struct {
			Code   string
			Status int
		}
	}
	testvectors.LoadSpec(t, "../../spec", "identity.yaml", &spec)
	listed := map[string]bool{}
	for _, e := range spec.Errors {
		listed[e.Code] = true
		if got := (&AccountError{Code: e.Code}).HTTPStatus(); got != e.Status {
			t.Errorf("%s: status %d, want %d", e.Code, got, e.Status)
		}
	}
	var extra []string
	for code := range maps.Keys(accountStatus) {
		if !listed[code] {
			extra = append(extra, code)
		}
	}
	slices.Sort(extra)
	if !slices.Equal(extra, goOnlyAccountCodes) {
		t.Fatalf("codes outside spec/identity.yaml: %v, want only %v", extra, goOnlyAccountCodes)
	}
}
