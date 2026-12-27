package bff

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestSessionHidesSIDAndStoresItExplicitly(t *testing.T) {
	sid := oauth2.MustSecret("private-session-id")
	s := Session{SID: sid, User: map[string]json.RawMessage{"sid": json.RawMessage(`"private-session-id"`)},
		Logout: &LogoutBinding{Issuer: "https://issuer.example", ClientID: "client", LogoutSubject: oauth2.LogoutSubject{Subject: "u", SID: &sid}},
		Tokens: TokenBundle{AccessToken: oauth2.MustSecret("private-access-token")}}
	data, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{string(data), fmt.Sprintf("%+v", s), fmt.Sprintf("%#v", s), fmt.Sprint(s.Logout)} {
		if strings.Contains(out, sid.Expose()) || strings.Contains(out, s.Tokens.AccessToken.Expose()) {
			t.Fatal("printed a session credential")
		}
	}
	stored := s.Stored()
	data, err = json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := decodeSession(data)
	if err != nil || !restored.SID.Equal(sid) || restored.Logout == nil || restored.Logout.SID == nil || !restored.Logout.SID.Equal(sid) || string(restored.User["sid"]) != `"private-session-id"` {
		t.Fatal("session ID did not round trip", err)
	}
	stored.SID = oauth2.SecretPlaceholder
	if _, err = stored.Restore(); err == nil {
		t.Fatal("accepted a placeholder session ID")
	}
}
