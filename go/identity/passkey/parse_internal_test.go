package passkey

import (
	"encoding/hex"
	"testing"
)

func TestShortestItemRefusesWhatAuthenticatorsNeverSend(t *testing.T) {
	for _, tc := range []struct {
		hex  string
		want bool
	}{
		{"a201020326", true},
		{"a2010203380600", false},     // -7 in two bytes
		{"5900020102", false},         // a two-byte string length in three bytes
		{"5a0000010000", false},       // a length that fits in two bytes in five
		{"1b0000000100000000", true},  // 2^32 needs eight bytes
		{"1b00000000ffffffff", false}, // one that fits in four
		{"f93c00", true},              // a half float keeps its width
		{"9f00ff", false},             // indefinite length
		{"c100", false},               // a tag
		{"5aff", false},               // a truncated head
		{"43aa", false},               // a string past the end
		{"8200", false},               // an array that ends early
		{"81818181818181818181818181818181818100", false},
	} {
		b, _ := hex.DecodeString(tc.hex)
		end, ok := shortestItem(b, 0, 0)
		if got := ok && end == len(b); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.hex, got, tc.want)
		}
	}
}

func TestStrictJSON(t *testing.T) {
	for raw, want := range map[string]bool{
		`{"a":1,"b":[{"c":2},{"c":3}]}`: true,
		`{"a":1,"a":2}`:                 false,
		`{"a":{"b":1,"b":1}}`:           false,
		`[{"a":1},{"a":1,"a":1}]`:       false,
		`{"a":1} {}`:                    false,
		`{"a":`:                         false,
		`{"a":[1,}`:                     false,
		`{"a":"\ud83d\ude00"}`:          true,
		`{"a":"\ud800"}`:                false,
		`{"a":"\ud800x"}`:               false,
		`{"a":"\ude00"}`:                false,
		`{"a":"\ud800\ud800"}`:          false,
		`{"a":"\\ud800"}`:               true,
		`{"a":"\u00e9\n"}`:              true,
		`{"a":"\uzzzz"}`:                false,
		`{"a":"\u12"}`:                  false,
	} {
		if got := strictJSON([]byte(raw)); got != want {
			t.Errorf("%s: %v, want %v", raw, got, want)
		}
	}
}
