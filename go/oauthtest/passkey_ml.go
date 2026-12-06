//go:build go1.27

package oauthtest

import (
	"crypto"
	"crypto/mldsa"
	"errors"
	"github.com/udibo/oauth2/go/identity/passkey"
)

func supportedTestML(a passkey.Algorithm) bool {
	return a == passkey.MLDSA44 || a == passkey.MLDSA65 || a == passkey.MLDSA87
}
func testMLKey(a passkey.Algorithm) (crypto.Signer, []byte, error) {
	var p mldsa.Parameters
	switch a {
	case passkey.MLDSA44:
		p = mldsa.MLDSA44()
	case passkey.MLDSA65:
		p = mldsa.MLDSA65()
	case passkey.MLDSA87:
		p = mldsa.MLDSA87()
	default:
		return nil, nil, errors.New("unsupported test key")
	}
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		return nil, nil, err
	}
	return k, k.PublicKey().Bytes(), nil
}
