//go:build !go1.27

package passkey_test

import (
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity/passkey"
)

func TestUnsupportedMLDSAConfig(t *testing.T) {
	a := setup(t)
	_, err := passkey.New(passkey.Options{RPID: rp, Name: "test", Clock: func() time.Time { return *a.now }, Store: a.store, Challenges: a.store, Origins: []string{origin}, Algorithms: []passkey.Algorithm{passkey.MLDSA44}})
	if err == nil {
		t.Fatal("accepted an algorithm unavailable on this toolchain")
	}
}
