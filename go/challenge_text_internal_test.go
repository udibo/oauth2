package oauth2

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBearerChallengeNarrowsDescriptionAndScopeToRFC6750Characters(t *testing.T) {
	got := bearerChallenge("api", "invalid_token", "bad \"token\"\x00\x7f \\ é", "read write", false)
	if !strings.Contains(got, `error_description="bad 'token' ? ?"`) || !strings.Contains(got, `scope="read write"`) {
		t.Fatal(got)
	}
	for _, scope := range []string{"read\twrite", `read "write"`, `read\write`, "lecture é"} {
		if got := bearerChallenge("api", "insufficient_scope", "", scope, false); strings.Contains(got, "scope=") {
			t.Fatalf("scope %q kept: %s", scope, got)
		}
	}
	if got := bearerChallenge("api", "server_error", "hidden", "read", true); strings.Contains(got, "error=") || !strings.Contains(got, `DPoP realm="api", algs="ES256"`) {
		t.Fatal("code outside the challenge set was named", got)
	}
}

func TestActorClaimStopsAtTheChainDepthLimit(t *testing.T) {
	nested := func(depth int) json.RawMessage {
		raw := `{"sub":"agent","client_id":"tool"}`
		for range depth {
			raw = `{"sub":"agent","client_id":"tool","act":` + raw + `}`
		}
		return json.RawMessage(raw)
	}
	if a, ok := actorClaim(nested(maxActorChainDepth-1), 1); !ok || a == nil || a.Actor == nil {
		t.Fatal("chain within the limit refused")
	}
	if _, ok := actorClaim(nested(maxActorChainDepth), 1); ok {
		t.Fatal("chain past the limit accepted")
	}
	if _, ok := actorClaim(json.RawMessage(`{"sub":"agent","client_id":"tool","act":{"sub":"only"}}`), 1); ok {
		t.Fatal("incomplete inner actor accepted")
	}
}
