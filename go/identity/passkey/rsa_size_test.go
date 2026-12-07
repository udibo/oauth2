package passkey

import (
	"math/big"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestRSAModulusSize(t *testing.T) {
	for _, bits := range []int{2047, 2048, 8192, 8193} {
		n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1)).Bytes()
		key, err := cbor.Marshal(map[int]any{1: 3, 3: -257, -1: append([]byte{0}, n...), -2: []byte{1, 0, 1}})
		if err != nil {
			t.Fatal(err)
		}
		got := credentialAlgorithm(key)
		if (got == RS256) != (bits >= 2048 && bits <= 8192) {
			t.Errorf("%d-bit modulus classified as %d", bits, got)
		}
	}
}
