package oauth2

import (
	"encoding/json"
	"errors"
)

// RecordedMaxAge distinguishes a legacy record that omitted maxAge, a request
// that explicitly had no maximum age, and a maximum age in seconds. The zero
// value is omitted when stored in an AuthRequestRecord.
type RecordedMaxAge struct {
	recorded  bool
	requested bool
	seconds   uint64
}

func NoMaxAgeRequested() RecordedMaxAge { return RecordedMaxAge{recorded: true} }
func MaxAgeSeconds(seconds uint64) RecordedMaxAge {
	return RecordedMaxAge{recorded: true, requested: true, seconds: seconds}
}
func (m RecordedMaxAge) Recorded() bool          { return m.recorded }
func (m RecordedMaxAge) Seconds() (uint64, bool) { return m.seconds, m.requested }

func (m RecordedMaxAge) MarshalJSON() ([]byte, error) {
	if !m.requested {
		return []byte("null"), nil
	}
	return json.Marshal(m.seconds)
}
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
// It contains a PKCE verifier and must be protected as a credential.
type AuthRequestRecord struct {
	// Binding pins a stored request to its client, redirect, browser and state.
	// Issuer and RequireIssuer preserve the metadata used by the initiating client.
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
	// ScopeForwardedSet preserves an explicit false. A true ScopeForwarded
	// is always encoded, including for records constructed by older callers.
	ScopeForwardedSet bool `json:"-"`
}

// pendingWire overrides just the fields whose absence changes callback policy.
type pendingFields AuthRequestRecord

type pendingWire struct {
	pendingFields
	ScopeForwarded json.RawMessage `json:"scopeForwarded,omitempty"`
}

func (p AuthRequestRecord) MarshalJSON() ([]byte, error) {
	w := pendingWire{pendingFields: pendingFields(p)}
	if p.ScopeForwarded || p.ScopeForwardedSet {
		w.ScopeForwarded, _ = json.Marshal(p.ScopeForwarded)
	}
	return json.Marshal(w)
}

func (p *AuthRequestRecord) UnmarshalJSON(data []byte) error {
	var w pendingWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	row := AuthRequestRecord(w.pendingFields)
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
