package identity

import (
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAccountErrorBoundary(t *testing.T) {
	cause := errors.New("private diagnostic")
	for code, want := range map[string]int{"passkey_limit_reached": 409, "passkey_not_registered": 409, "forbidden_origin": 403, "mfa_not_enrolled": 409, "rate_limited": 429, "unexpected": 500} {
		e := &AccountError{Code: code, Message: "private context", Cause: cause, RetryAfter: 1500 * time.Millisecond}
		if !errors.Is(e, cause) || e.HTTPStatus() != want || e.Error() != "private context" {
			t.Fatal(code)
		}
		w := httptest.NewRecorder()
		publicAccountError(w, e)
		if w.Code != want || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "unexpected") {
			t.Fatal(w.Body.String())
		}
		if code == "rate_limited" && w.Header().Get("Retry-After") != "2" {
			t.Fatal("wrong retry interval")
		}
	}
}
func TestPasswordSalt(t *testing.T) {
	for _, size := range []int{0, 1, 32} {
		a, err := NewPasswordSalt(size)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := hex.DecodeString(a)
		if size == 0 {
			size = 16
		}
		if err != nil || len(raw) != size {
			t.Fatal("salt size", err)
		}
	}
	for _, size := range []int{-1, 65537} {
		if _, err := NewPasswordSalt(size); err == nil {
			t.Fatal(size)
		}
	}
}
