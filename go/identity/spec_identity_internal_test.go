package identity

import (
	"maps"
	"slices"
	"testing"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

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
	if len(extra) > 0 {
		t.Fatalf("codes outside spec/identity.yaml: %v", extra)
	}
}
