package bff

import "testing"

func TestLoginStateKeepsTheThreeNewestSignInsAndTheRecordedSession(t *testing.T) {
	s := loginState{binding: "browser", session: "session.id"}
	for _, state := range []string{"a", "b", "c", "d"} {
		s.add(state)
	}
	s = parseLoginState(s.String())
	if s.binding != "browser" || s.session != "session.id" || len(s.pending) != 3 || s.pending[0] != stateDigest("b") {
		t.Fatalf("parsed %+v", s)
	}
	s.remove("c")
	if len(s.pending) != 2 || s.pending[1] != stateDigest("d") {
		t.Fatalf("after remove %+v", s)
	}
}
