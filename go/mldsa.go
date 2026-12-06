//go:build go1.27

package oauth2

import (
	"crypto/mldsa"
	"errors"
)

func mlDSAAlgorithms() []string { return []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} }

func generateMLDSAKey(alg string) (any, error) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "ML-DSA-65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "ML-DSA-87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, errors.New("unsupported issuer signing algorithm")
	}
}

func matchesMLDSAKey(key any, alg string) bool {
	k, ok := key.(*mldsa.PublicKey)
	return ok && k != nil && k.Parameters().String() == alg
}
