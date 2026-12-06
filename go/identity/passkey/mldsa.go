//go:build go1.27

package passkey

import "github.com/go-webauthn/webauthn/protocol/webauthncose"

const supportsMLDSA = true

// ParsePublicKey has validated the AKP key type, public bytes and parameter set.
func mlDSAAlgorithm(key any) Algorithm {
	if pk, ok := key.(webauthncose.AKPPublicKeyData); ok {
		return Algorithm(pk.Algorithm)
	}
	return 0
}
