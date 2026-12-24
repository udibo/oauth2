package requesthost

import "testing"

func TestEndsInDot(t *testing.T) {
	for host, want := range map[string]bool{
		"a.example.": true, "a.example.:8443": true, "A.EXAMPLE%2E": true, "a.example.:80a": true, "a.example.:": true, ".": true,
		"": false, "a.example": false, "a.example:8443": false, "127.0.0.1:80": false, "[::1]": false, "[::ffff:127.0.0.1]": false, "[::1]:80": false,
	} {
		if got := EndsInDot(host); got != want {
			t.Errorf("EndsInDot(%q) = %v", host, got)
		}
	}
}
