package oauth2

import (
	"encoding/json"
	"errors"
	"time"
)

// RecordedMaxAge distinguishes a legacy record that omitted maxAge, a request
// that explicitly had no maximum age, and a maximum age in seconds. The zero
// value is omitted when stored in an AuthRequestRecord.
type RecordedMaxAge struct {
	recorded  bool
	requested bool
	seconds   uint64
}

// NoMaxAgeRequested records a request that set no maximum authentication age.
func NoMaxAgeRequested() RecordedMaxAge { return RecordedMaxAge{recorded: true} }

// MaxAgeSeconds records a request's max_age parameter in seconds.
func MaxAgeSeconds(seconds uint64) RecordedMaxAge {
	return RecordedMaxAge{recorded: true, requested: true, seconds: seconds}
}

// Recorded reports whether the record stored a max_age decision at all. Records
// written before the field existed report false.
func (m RecordedMaxAge) Recorded() bool { return m.recorded }

// Seconds returns the requested maximum age and whether one was requested.
func (m RecordedMaxAge) Seconds() (uint64, bool) { return m.seconds, m.requested }

// MarshalJSON encodes the maximum age as null for no maximum or as a number of
// seconds.
func (m RecordedMaxAge) MarshalJSON() ([]byte, error) {
	if !m.requested {
		return []byte("null"), nil
	}
	return json.Marshal(m.seconds)
}

// UnmarshalJSON decodes a value written by MarshalJSON.
func (m *RecordedMaxAge) UnmarshalJSON(raw []byte) error {
	var seconds *uint64
	if err := json.Unmarshal(raw, &seconds); err != nil {
		return err
	}
	if seconds == nil {
		*m = NoMaxAgeRequested()
	} else {
		*m = MaxAgeSeconds(*seconds)
	}
	return nil
}

// AuthRequestRecord is the server-side record of a pending authorization request.
// It contains a PKCE verifier and must be protected as a credential. To write
// it as JSON, store [AuthRequestRecord.Stored] and read it back with
// [StoredAuthRequestRecord.Restore]; encoding the record itself writes
// [SecretPlaceholder] for its secrets.
type AuthRequestRecord struct {
	// Binding pins a stored request to its client, redirect, browser and state.
	// Issuer and RequireIssuer preserve the metadata used by the initiating client.
	Binding         string
	Issuer          string
	AlternateIssuer string
	RequireIssuer   *bool
	CodeVerifier    Secret
	ReturnTo        string
	Scope           string
	MaxAge          RecordedMaxAge
	ScopeForwarded  bool
	ReplacesSession Secret
	ExpiresAt       *time.Time
	CreatedAt       time.Time
	// ScopeForwardedSet preserves an explicit false. A true ScopeForwarded
	// is always encoded, including for records constructed by older callers.
	ScopeForwardedSet bool
}

// StoredAuthRequestRecord is the JSON form of an [AuthRequestRecord], with
// its secrets as plain text. Treat it as a credential.
type StoredAuthRequestRecord struct {
	Binding         string         `json:"binding,omitempty"`
	Issuer          string         `json:"issuer,omitempty"`
	AlternateIssuer string         `json:"alternateIssuer,omitempty"`
	RequireIssuer   *bool          `json:"requireIssuer,omitempty"`
	CodeVerifier    string         `json:"codeVerifier"`
	ReturnTo        string         `json:"returnTo,omitempty"`
	Scope           string         `json:"scope,omitempty"`
	MaxAge          RecordedMaxAge `json:"maxAge,omitzero"`
	ScopeForwarded  bool           `json:"scopeForwarded,omitempty"`
	ReplacesSession string         `json:"replacesSession,omitempty"`
	ExpiresAt       *int64         `json:"expiresAt,omitempty"`
	CreatedAt       int64          `json:"createdAt"`
	// ScopeForwardedSet preserves an explicit false.
	ScopeForwardedSet bool `json:"-"`
}

// Stored exposes the record's secrets for a store to write.
func (p AuthRequestRecord) Stored() StoredAuthRequestRecord {
	return StoredAuthRequestRecord{Binding: p.Binding, Issuer: p.Issuer, AlternateIssuer: p.AlternateIssuer, RequireIssuer: p.RequireIssuer, CodeVerifier: p.CodeVerifier.Expose(), ReturnTo: p.ReturnTo, Scope: p.Scope, MaxAge: p.MaxAge, ScopeForwarded: p.ScopeForwarded, ReplacesSession: p.ReplacesSession.Expose(), ExpiresAt: storedMillis(p.ExpiresAt), CreatedAt: p.CreatedAt.UnixMilli(), ScopeForwardedSet: p.ScopeForwardedSet}
}

// Restore wraps the stored secrets again. It fails when a secret is
// [SecretPlaceholder], which means the record was written without Stored.
func (p StoredAuthRequestRecord) Restore() (AuthRequestRecord, error) {
	verifier, err := NewSecret(p.CodeVerifier)
	if err != nil {
		return AuthRequestRecord{}, err
	}
	replaces, err := NewSecret(p.ReplacesSession)
	if err != nil {
		return AuthRequestRecord{}, err
	}
	return AuthRequestRecord{Binding: p.Binding, Issuer: p.Issuer, AlternateIssuer: p.AlternateIssuer, RequireIssuer: p.RequireIssuer, CodeVerifier: verifier, ReturnTo: p.ReturnTo, Scope: p.Scope, MaxAge: p.MaxAge, ScopeForwarded: p.ScopeForwarded, ReplacesSession: replaces, ExpiresAt: restoreMillis(p.ExpiresAt), CreatedAt: time.UnixMilli(p.CreatedAt), ScopeForwardedSet: p.ScopeForwardedSet}, nil
}

// pendingWire overrides just the fields whose absence changes callback policy.
type pendingFields StoredAuthRequestRecord

type pendingWire struct {
	pendingFields
	ScopeForwarded json.RawMessage `json:"scopeForwarded,omitempty"`
}

// MarshalJSON encodes the record in its stored form, with secrets as Stored
// values.
func (p StoredAuthRequestRecord) MarshalJSON() ([]byte, error) {
	w := pendingWire{pendingFields: pendingFields(p)}
	if p.ScopeForwarded || p.ScopeForwardedSet {
		w.ScopeForwarded, _ = json.Marshal(p.ScopeForwarded)
	}
	return json.Marshal(w)
}

// UnmarshalJSON decodes a record written by MarshalJSON.
func (p *StoredAuthRequestRecord) UnmarshalJSON(data []byte) error {
	var w pendingWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	row := StoredAuthRequestRecord(w.pendingFields)
	if w.ScopeForwarded != nil {
		switch string(w.ScopeForwarded) {
		case "true":
			row.ScopeForwarded = true
		case "false":
		default:
			return errors.New("invalid scopeForwarded")
		}
		row.ScopeForwardedSet = true
	}
	*p = row
	return nil
}

func storedMillis(value *time.Time) *int64 {
	if value == nil {
		return nil
	}
	return new(value.UnixMilli())
}
func restoreMillis(value *int64) *time.Time {
	if value == nil {
		return nil
	}
	return new(time.UnixMilli(*value))
}
