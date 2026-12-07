// Package textlen counts string lengths in the units spec/text.yaml names.
package textlen

import "unicode/utf16"

// UTF16 is the length of s in UTF-16 code units, as a TypeScript string
// length counts it. Each invalid UTF-8 byte counts as one unit.
func UTF16(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}
