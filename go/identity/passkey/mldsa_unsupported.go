//go:build !go1.27

package passkey

const supportsMLDSA = false

func mlDSAAlgorithm(any) Algorithm { return 0 }
