package oauth2

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go/internal/testvectors"
)

func TestDPoPProofIDsAreLimitedInUTF16CodeUnits(t *testing.T) {
	key, err := NewDPoPKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 0)
	clock := func() time.Time { return now }
	target := "https://api.example/items"
	proof := func(jti string) string {
		payload, _ := json.Marshal(map[string]any{"jti": jti, "htm": "GET", "htu": target, "iat": now.Unix()})
		obj, err := key.signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		compact, err := obj.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}
	for _, tc := range []struct {
		name, jti string
		accepted  bool
	}{
		{"256 two-byte code points", strings.Repeat("é", 256), true},
		{"257 two-byte code points", strings.Repeat("é", 257), false},
		{"128 astral code points", strings.Repeat("😀", 128), true},
		{"129 astral code points", strings.Repeat("😀", 129), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verifier := DPoPVerifier{Clock: clock, Replay: NewMemoryDPoPReplayStore(clock)}
			_, err := verifier.Verify(t.Context(), proof(tc.jti), "GET", target, "", key.Thumbprint())
			if (err == nil) != tc.accepted {
				t.Fatalf("accepted %v, want %v (%v)", err == nil, tc.accepted, err)
			}
		})
	}
}

func TestSpecTextRulesNameTheirVectors(t *testing.T) {
	var spec struct {
		Rules []struct{ ID, Vector, Rule string }
	}
	testvectors.LoadSpec(t, "../spec", "text.yaml", &spec)
	body, err := os.ReadFile("../conformance/vectors/text.json")
	if err != nil {
		t.Fatal(err)
	}
	var sections map[string]json.RawMessage
	if err := json.Unmarshal(body, &sections); err != nil {
		t.Fatal(err)
	}
	delete(sections, "description")
	ids, named := map[string]bool{}, map[string]bool{}
	for _, r := range spec.Rules {
		if ids[r.ID] || r.Rule == "" {
			t.Fatalf("rule %q is repeated or empty", r.ID)
		}
		ids[r.ID] = true
		switch {
		case strings.HasSuffix(r.Vector, ".json"):
			if _, err := os.Stat("../conformance/vectors/" + r.Vector); err != nil {
				t.Fatalf("%s names %s: %v", r.ID, r.Vector, err)
			}
		case r.Vector != "":
			if _, ok := sections[r.Vector]; !ok {
				t.Fatalf("%s names missing text.json section %s", r.ID, r.Vector)
			}
			named[r.Vector] = true
		}
	}
	for section := range sections {
		if !named[section] {
			t.Fatalf("text.json section %s has no rule", section)
		}
	}
	if !ids["length-units"] {
		t.Fatal("length-units rule missing; TestDPoPProofIDsAreLimitedInUTF16CodeUnits and the BFF recorded-session test check it")
	}
}

func TestSpecPresenceAuthRequestMaxAgeKeepsThreeStates(t *testing.T) {
	var spec struct {
		Fields []struct {
			Name  string
			Forms map[string]string
		}
	}
	testvectors.LoadSpec(t, "../spec", "presence.yaml", &spec)
	forms := map[string]string{}
	for _, f := range spec.Fields {
		if f.Forms["go"] == "" {
			t.Fatalf("%s names no Go form", f.Name)
		}
		forms[f.Name] = f.Forms["go"]
	}
	if !strings.HasPrefix(forms["auth-request-max-age"], "RecordedMaxAge") || !strings.HasPrefix(forms["passkey-assertion-user-handle"], "assertionUserHandle") {
		t.Fatalf("Go forms %v; update this test and identity/passkey's with the spec", forms)
	}
	for _, tc := range []struct{ stored, recorded, requested string }{
		{`{}`, "absent", `{}`},
		{`{"maxAge":null}`, "null", `{"maxAge":null}`},
		{`{"maxAge":0}`, "value", `{"maxAge":0}`},
		{`{"maxAge":300}`, "value", `{"maxAge":300}`},
	} {
		var r StoredAuthRequestRecord
		if err := json.Unmarshal([]byte(tc.stored), &r); err != nil {
			t.Fatal(err)
		}
		_, requested := r.MaxAge.Seconds()
		state := map[[2]bool]string{{false, false}: "absent", {true, false}: "null", {true, true}: "value"}[[2]bool{r.MaxAge.Recorded(), requested}]
		if state != tc.recorded {
			t.Fatalf("%s read as %s", tc.stored, state)
		}
		out, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var members map[string]json.RawMessage
		_ = json.Unmarshal(out, &members)
		back := "{}"
		if raw, ok := members["maxAge"]; ok {
			back = `{"maxAge":` + string(raw) + `}`
		}
		if back != tc.requested {
			t.Fatalf("%s stored back as %s", tc.stored, back)
		}
	}
}
