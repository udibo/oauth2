package passkey

import (
	"encoding/base64"
	"testing"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestSpecPresenceAssertionUserHandle(t *testing.T) {
	var spec struct {
		Fields []struct {
			Name  string
			Forms map[string]string
		}
	}
	testvectors.LoadSpec(t, "../../../spec", "presence.yaml", &spec)
	for _, f := range spec.Fields {
		if f.Name == "passkey-assertion-user-handle" && f.Forms["go"] != "assertionUserHandle" {
			t.Fatalf("spec names Go form %q", f.Forms["go"])
		}
	}
	userID := "user-1"
	encoded := base64.RawURLEncoding.EncodeToString([]byte(userID))
	for _, tc := range []struct {
		name, response string
		verifies       bool
	}{
		{"absent", `{"response":{}}`, true},
		{"empty string", `{"response":{"userHandle":""}}`, true},
		{"null", `{"response":{"userHandle":null}}`, false},
		{"owner", `{"response":{"userHandle":"` + encoded + `"}}`, true},
		{"someone else", `{"response":{"userHandle":"` + base64.RawURLEncoding.EncodeToString([]byte("user-2")) + `"}}`, false},
	} {
		handle, err := readUserHandle([]byte(tc.response))
		if err != nil {
			t.Fatal(tc.name, err)
		}
		if handle.matches(userID) != tc.verifies {
			t.Errorf("%s: verifies %v", tc.name, !tc.verifies)
		}
	}
}
