package bff

import (
	"encoding/json"
	"testing"
	"time"
)

func TestSessionRetainsStoredMilliseconds(t *testing.T) {
	const legacy = `{"tokens":{"accessToken":"example","tokenType":"Bearer"},"createdAt":1700000000123,"updatedAt":1700000000456}`
	session, err := decodeSession([]byte(legacy))
	if err != nil {
		t.Fatal(err)
	}
	if !session.CreatedAt.Equal(time.UnixMilli(1700000000123)) || !session.UpdatedAt.Equal(time.UnixMilli(1700000000456)) {
		t.Fatalf("restored creation %v and update %v", session.CreatedAt, session.UpdatedAt)
	}
	encoded, err := json.Marshal(session.Stored())
	if err != nil {
		t.Fatal(err)
	}
	var record struct{ CreatedAt, UpdatedAt int64 }
	if err := json.Unmarshal(encoded, &record); err != nil {
		t.Fatal(err)
	}
	if record.CreatedAt != 1700000000123 || record.UpdatedAt != 1700000000456 {
		t.Fatalf("stored creation %d and update %d", record.CreatedAt, record.UpdatedAt)
	}
}
