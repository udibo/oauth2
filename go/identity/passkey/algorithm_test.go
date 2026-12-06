package passkey_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity/passkey"
)

func TestRegistrationAlgorithms(t *testing.T) {
	a := setup(t)
	for _, algs := range [][]passkey.Algorithm{{}, {passkey.EdDSA, passkey.EdDSA}, {12345}} {
		_, err := passkey.New(passkey.Options{RPID: rp, Name: "test", Clock: func() time.Time { return *a.now }, Store: a.store, Challenges: a.store, Origins: []string{origin}, Algorithms: algs})
		if err == nil {
			t.Fatal("accepted invalid allowlist", algs)
		}
	}
}
