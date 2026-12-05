package bff_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

// Decode the resealed cookie without using Pending again. A typed round trip
// alone can lose an absent member in both the actual and expected records.
func TestPendingCookiePreservesLoginControls(t *testing.T) {
	const label = "udibo:oauth2:bff:auth-request-cookie:v1"
	secret := []byte("a secret long enough for cookie keys")
	keys, err := bff.NewCookieKeys([][]byte{secret}, "", func() time.Time { return time.UnixMilli(1000) })
	if err != nil {
		t.Fatal(err)
	}
	wire, err := oauthcrypto.DeriveSealKey(secret, label)
	if err != nil {
		t.Fatal(err)
	}
	for _, fields := range []string{"", `,"maxAge":null`, `,"maxAge":0,"scopeForwarded":false`, `,"maxAge":60,"scopeForwarded":true`, `,"scopeForwarded":false`} {
		input := []byte(`{"state":{"codeVerifier":"secret","createdAt":1000` + fields + `}}`)
		rows, err := keys.OpenPending(wire.Seal(input))
		if err != nil {
			t.Fatal(err)
		}
		cookie, err := keys.SealPending(rows)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := wire.Open(cookie)
		if err != nil {
			t.Fatal(err)
		}
		var got, want map[string]map[string]json.RawMessage
		if json.Unmarshal(plain, &got) != nil || json.Unmarshal(input, &want) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("login controls %s changed; got maxAge=%s scopeForwarded=%s", fields, got["state"]["maxAge"], got["state"]["scopeForwarded"])
		}
	}
}
