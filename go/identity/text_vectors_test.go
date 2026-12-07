package identity

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestTextVectors(t *testing.T) {
	var v struct {
		Identifiers []struct {
			Name, Input, Kind, Value string
		}
		EmailFold []struct {
			Name, Input, Output string
		} `json:"emailFold"`
		// The root package's TestTextVectors replays these.
		FormDecode         json.RawMessage `json:"formDecode"`
		NonNegativeInteger json.RawMessage `json:"nonNegativeInteger"`
	}
	testvectors.Load(t, "../../conformance/vectors", "text", &v)
	for _, row := range v.Identifiers {
		t.Run("identifiers/"+row.Name, func(t *testing.T) {
			var kind, value string
			record := func(k string) IdentifierLookup[struct{}] {
				return func(_ context.Context, s string) (struct{}, bool, error) {
					kind, value = k, s
					return struct{}{}, false, nil
				}
			}
			lookups := IdentifierLookups[struct{}]{
				EmailIdentifier:    record("email"),
				UsernameIdentifier: record("username"),
				PhoneIdentifier:    record("phone"),
			}
			if _, _, err := lookups.Resolve(context.Background(), row.Input); err != nil {
				t.Fatal(err)
			}
			if kind != row.Kind || value != row.Value {
				t.Fatalf("got %s %q", kind, value)
			}
		})
	}
	for _, row := range v.EmailFold {
		t.Run("emailFold/"+row.Name, func(t *testing.T) {
			if got := OTPRateKey("sign-in", row.Input); got != "otp:sign-in:"+row.Output {
				t.Fatalf("got %q", got)
			}
		})
	}
}
