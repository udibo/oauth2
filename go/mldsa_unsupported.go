//go:build !go1.27

package oauth2

import "errors"

func mlDSAAlgorithms() []string { return nil }
func generateMLDSAKey(string) (any, error) {
	return nil, errors.New("unsupported issuer signing algorithm on this Go toolchain")
}
func matchesMLDSAKey(any, string) bool { return false }
