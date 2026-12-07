package identity

import (
	"errors"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestBuiltInLegacyChecksPastTheLimitAreNotChecked(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	custom := PBKDF2Verifier{}
	bounded := boundBuiltInVerifiers([]LegacyPasswordVerifier{BcryptVerifier, custom})
	if bounded[1] != custom {
		t.Fatal("wrapped an application verifier")
	}
	v, ok := bounded[0].(boundedVerifier)
	if !ok || v.ID() != "bcrypt" || cap(v.slots) != builtInLegacyChecks {
		t.Fatal("built-in verifier not bounded")
	}
	for range builtInLegacyChecks {
		v.slots <- struct{}{}
	}
	if match, err := v.Verify(t.Context(), "password", string(hash)); match || !errors.Is(err, ErrPasswordNotChecked) {
		t.Fatal("check past the limit ran", match, err)
	}
	<-v.slots
	if match, err := v.Verify(t.Context(), "password", string(hash)); !match || err != nil {
		t.Fatal("check within the limit refused", match, err)
	}
	if len(v.slots) != builtInLegacyChecks-1 {
		t.Fatal("slot not released")
	}
}
