package oauth2_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
)

func FuzzProtocolParsing(f *testing.F) {
	for _, seed := range []string{"", "read write read", "urn:example:grant", "/path?next=value", "/home/../dashboard", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "café", "a b", "\x00", "%"} {
		f.Add(seed)
	}
	base, _ := url.Parse("https://client.example/")
	f.Fuzz(func(t *testing.T, value string) {
		if scope, err := oauth2.ParseScope(value); err == nil {
			canonical, err := oauth2.ParseScope(scope.String())
			if err != nil || !canonical.Equal(scope) {
				t.Fatal("scope round trip")
			}
		}
		if grant, err := oauth2.ParseGrantType(value); err == nil {
			wire, err := json.Marshal(grant)
			if err != nil {
				t.Fatal(err)
			}
			var decoded oauth2.GrantType
			if err := json.Unmarshal(wire, &decoded); err != nil || decoded != grant || string(decoded) != value {
				t.Fatal("grant round trip")
			}
		}
		if oauth2.ValidVerifier(value) && !oauth2.VerifyCodeChallenge(value, oauth2.S256Challenge(value), "S256") {
			t.Fatal("verifier round trip")
		}
		target := bff.SafeReturnTo(value, bff.ReturnToOptions{})
		u, err := url.Parse(target)
		if err != nil {
			t.Fatal("invalid return target")
		}
		dest := base.ResolveReference(u)
		if dest.Scheme != base.Scheme || dest.Host != base.Host || strings.HasPrefix(dest.EscapedPath(), "//") {
			t.Fatal("return target changed origin or resolved to a network path")
		}
	})
}
func FuzzBasicCredentials(f *testing.F) {
	f.Add("client", "secret")
	f.Add("name +@", "a:b/ç")
	f.Add("name%2B", "&")
	f.Fuzz(func(t *testing.T, id, secret string) {
		if id == "" || !utf8.ValidString(id) || !utf8.ValidString(secret) {
			return
		}
		parsedID, parsedSecret, ok := oauth2.ParseBasicAuth(oauth2.BasicAuth(id, secret))
		if !ok || parsedID != id || parsedSecret != secret {
			t.Fatal("credential round trip")
		}
	})
}
