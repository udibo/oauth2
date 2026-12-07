package oauth2

import (
	"encoding/json"
	"testing"

	"github.com/udibo/oauth2/go/internal/formurl"
	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestTextVectors(t *testing.T) {
	var v struct {
		FormDecode []struct {
			Name, Body string
			Pairs      [][2]string
		} `json:"formDecode"`
		NonNegativeInteger []struct {
			Name, Input string
			Value       *int64
		} `json:"nonNegativeInteger"`
		// identity.TestTextVectors replays these.
		Identifiers json.RawMessage
		EmailFold   json.RawMessage `json:"emailFold"`
	}
	testvectors.Load(t, "../conformance/vectors", "text", &v)
	for _, row := range v.FormDecode {
		t.Run("formDecode/"+row.Name, func(t *testing.T) {
			got := formurl.Parse(row.Body)
			if len(got) != len(row.Pairs) {
				t.Fatalf("got %q", got)
			}
			for i, pair := range got {
				if pair.Name != row.Pairs[i][0] || pair.Value != row.Pairs[i][1] {
					t.Fatalf("got %q", got)
				}
			}
		})
	}
	for _, row := range v.NonNegativeInteger {
		t.Run("nonNegativeInteger/"+row.Name, func(t *testing.T) {
			age, ok := parseMaxAge(row.Input)
			if row.Value == nil {
				if ok {
					t.Fatalf("accepted %d", age)
				}
			} else if !ok || age != *row.Value {
				t.Fatalf("got %d %v", age, ok)
			}
		})
	}
}
