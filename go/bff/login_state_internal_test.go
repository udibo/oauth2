package bff

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestLoginStateKeepsTheThreeNewestSignInsAndTheRecordedSession(t *testing.T) {
	s := loginState{binding: "browser", session: oauth2.MustSecret("session.id")}
	for _, state := range []string{"a", "b", "c", "d"} {
		s.add(state)
	}
	encoded := base64.RawURLEncoding.EncodeToString([]byte("session.id"))
	cookie := s.encodeCookie()
	if !strings.HasSuffix(cookie, ".s:"+encoded) {
		t.Fatal("recorded session missing from cookie")
	}
	if printed := fmt.Sprint(s); strings.Contains(printed, encoded) || strings.Contains(printed, "session.id") {
		t.Fatal("printed the recorded session")
	}
	s = parseLoginState(cookie)
	if s.binding != "browser" || !s.session.EqualString("session.id") || len(s.pending) != 3 || s.pending[0] != stateDigest("b") {
		t.Fatalf("parsed %+v", s)
	}
	s.remove("c")
	if len(s.pending) != 2 || s.pending[1] != stateDigest("d") {
		t.Fatalf("after remove %+v", s)
	}
}
