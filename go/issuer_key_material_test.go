package oauth2

import (
	"encoding/json"
	"testing"
)

func TestIssuerKeyMaterial(t *testing.T) {
	for _, alg := range SigningAlgorithms() {
		t.Run(alg, func(t *testing.T) {
			key, err := GenerateSigningKey(alg)
			if err != nil {
				t.Fatal(err)
			}
			if key.KeyID == "" || key.Algorithm != alg {
				t.Fatal("missing key metadata")
			}
			raw, err := json.Marshal(key)
			if err != nil {
				t.Fatal(err)
			}
			imported, err := ImportSigningKey(raw)
			if err != nil || imported.KeyID != key.KeyID {
				t.Fatal("key import", err)
			}
			var fields map[string]json.RawMessage
			if err = json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			delete(fields, "kid")
			if alg == "ES256" || alg == "RS256" {
				delete(fields, "alg")
			}
			raw, err = json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			derived, err := ImportSigningKey(raw)
			if err != nil || derived.KeyID == "" || derived.Algorithm != alg {
				t.Fatal("key ID derivation", err)
			}
			second, err := ImportSigningKey(raw)
			if err != nil || second.KeyID != derived.KeyID {
				t.Fatal("unstable thumbprint")
			}
			public, err := json.Marshal(key.Public())
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ImportSigningKey(public); err == nil {
				t.Fatal("imported a public signing key")
			}
			fields["key_ops"] = json.RawMessage(`["verify"]`)
			raw, err = json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = ImportSigningKey(raw); err == nil {
				t.Fatal("accepted a verify-only key")
			}
		})
	}
	if _, err := GenerateSigningKey("HS256"); err == nil {
		t.Fatal("accepted symmetric algorithm")
	}
}
