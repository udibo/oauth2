package oauth2

import (
	"bytes"
	"encoding/json"
	"math"
	"time"
)

// Clock supplies the current time. Applications can pass time.Now.
type Clock func() time.Time

// StoredExpired compares credential times in whole milliseconds. A missing
// expiry means the credential has no time limit. A negative skew fails closed.
func StoredExpired(now time.Time, expiry *time.Time, skew time.Duration) bool {
	if skew < 0 {
		return true
	}
	return expiry != nil && now.UnixMilli() >= expiry.Add(skew).UnixMilli()
}

// JWTExpired checks a raw exp claim in seconds. Pass nil for an absent claim.
// Access and ID token readers must set required.
func JWTExpired(now time.Time, exp json.RawMessage, skew time.Duration, required bool) bool {
	if skew < 0 {
		return true
	}
	if exp == nil {
		return required
	}
	var seconds float64
	if err := json.Unmarshal(exp, &seconds); err != nil || bytes.Equal(bytes.TrimSpace(exp), []byte("null")) {
		return true
	}
	deadline := seconds + skew.Seconds()
	return math.IsInf(deadline, 0) || float64(now.Unix()) >= deadline
}
