//go:build !go1.27

package oauthtest

import (
	"crypto"
	"errors"
	"github.com/udibo/oauth2/go/identity/passkey"
)

func supportedTestML(passkey.Algorithm) bool { return false }
func testMLKey(passkey.Algorithm) (crypto.Signer, []byte, error) {
	return nil, nil, errors.New("ML-DSA test credentials require Go 1.27")
}
