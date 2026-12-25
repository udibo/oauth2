package identity_test

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

func TestAuthenticatorProvisioning(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXP"
	totp := identity.TOTP{Algorithm: "SHA-256", Digits: 8, Period: 45 * time.Second}
	raw, err := totp.ProvisioningURI(strings.ToLower(secret), "My: Org", "a/b+@example.org")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || u.EscapedPath() != "/My%3A%20Org:a%2Fb%2B%40example.org" || q.Get("secret") != secret || q.Get("issuer") != "My: Org" || q.Get("algorithm") != "SHA256" || q.Get("digits") != "8" || q.Get("period") != "45" {
		t.Fatal("incorrect provisioning URI")
	}
	for _, invalid := range []string{"", "0", "A!B"} {
		if _, err := totp.ProvisioningURI(invalid, "issuer", "user"); err == nil {
			t.Fatal("invalid provisioning secret accepted")
		}
	}
}

func TestRecoveryMatchIndex(t *testing.T) {
	codes, err := identity.NewRecoveryCodes(3)
	if err != nil {
		t.Fatal(err)
	}
	hashes := []string{codes[0].Hash, codes[1].Hash, codes[2].Hash}
	for i, v := range codes {
		index, ok := identity.MatchRecoveryCode(strings.ToLower(v.Code.Expose()), hashes)
		if !ok || index != i {
			t.Fatal(index, ok)
		}
	}
	if i, ok := identity.MatchRecoveryCode("invalid", hashes); ok || i != -1 {
		t.Fatal(i, ok)
	}
	if _, ok := identity.MatchRecoveryCode(codes[0].Code.Expose(), nil); ok {
		t.Fatal("matched against an empty set")
	}
	if got := identity.NormalizeRecoveryCode(" abcd-efgh 2345\tjkmn "); got != "ABCDEFGH2345JKMN" {
		t.Fatal(got)
	}
}
