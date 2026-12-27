package identity_test

import (
	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/internal/testvectors"
	"testing"
)

func TestNativePasswordVectors(t *testing.T) {
	var v struct {
		Description string
		Cases       []struct {
			Writer, Password string
			Credential       identity.PasswordCredential
		}
	}
	testvectors.Load(t, "../../conformance/vectors", "password-credentials", &v)
	h, err := identity.NewMixedPasswordHasher(identity.MixedPasswordOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range v.Cases {
		t.Run(c.Writer+"/"+c.Credential.Params.Algorithm, func(t *testing.T) {
			if ok, err := h.Verify(t.Context(), c.Password, c.Credential); err != nil || !ok {
				t.Fatalf("credential rejected: %v", err)
			}
		})
	}
}
