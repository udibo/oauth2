// Package formurl decodes application/x-www-form-urlencoded text the way the
// WHATWG URL standard does, as spec/text.yaml requires: "+" is a space, a
// malformed percent sequence is kept as written, bytes that are not UTF-8
// become U+FFFD, and decoding never fails.
package formurl

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// Pair is one name and value, in the order sent.
type Pair struct {
	Name  string
	Value string
}

// Parse decodes raw into its pairs in order.
func Parse(raw string) []Pair {
	var pairs []Pair
	for _, piece := range strings.Split(raw, "&") {
		if piece == "" {
			continue
		}
		name, value, _ := strings.Cut(piece, "=")
		pairs = append(pairs, Pair{Name: decode(name), Value: decode(value)})
	}
	return pairs
}

// Values decodes raw into url.Values.
func Values(raw string) url.Values {
	values := url.Values{}
	for _, pair := range Parse(raw) {
		values[pair.Name] = append(values[pair.Name], pair.Value)
	}
	return values
}

func decode(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			out = append(out, ' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			out = append(out, c)
		}
	}
	return decodeUTF8(out)
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	default:
		return c - 'a' + 10
	}
}

func decodeUTF8(b []byte) string {
	var out strings.Builder
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r != utf8.RuneError || size > 1 {
			out.WriteRune(r)
			i += size
			continue
		}
		out.WriteRune(utf8.RuneError)
		i += invalidLength(b[i:])
	}
	return out.String()
}

func invalidLength(b []byte) int {
	lead := b[0]
	var need int
	lower, upper := byte(0x80), byte(0xBF)
	switch {
	case lead >= 0xC2 && lead <= 0xDF:
		need = 1
	case lead >= 0xE0 && lead <= 0xEF:
		need = 2
		if lead == 0xE0 {
			lower = 0xA0
		} else if lead == 0xED {
			upper = 0x9F
		}
	case lead >= 0xF0 && lead <= 0xF4:
		need = 3
		if lead == 0xF0 {
			lower = 0x90
		} else if lead == 0xF4 {
			upper = 0x8F
		}
	default:
		return 1
	}
	n := 1
	for ; n <= need && n < len(b); n++ {
		if b[n] < lower || b[n] > upper {
			break
		}
		lower, upper = 0x80, 0xBF
	}
	return n
}
