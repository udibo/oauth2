package oauth2

import (
	"encoding/json"
	"errors"
)

// AuthRequestRecord is the server-side record of a pending authorization request.
// It contains a PKCE verifier and must be protected as a credential.
type AuthRequestRecord struct {
	// Binding pins a stored request to its client, redirect, browser and state.
	// Issuer and RequireIssuer preserve the metadata used by the initiating client.
	Binding         string `json:"binding,omitempty"`
	Issuer          string `json:"issuer,omitempty"`
	RequireIssuer   *bool  `json:"requireIssuer,omitempty"`
	CodeVerifier    string `json:"codeVerifier"`
	ReturnTo        string `json:"returnTo,omitempty"`
	Scope           string `json:"scope,omitempty"`
	MaxAge          *int64 `json:"maxAge"`
	ScopeForwarded  bool   `json:"scopeForwarded,omitempty"`
	ReplacesSession string `json:"replacesSession,omitempty"`
	CreatedAt       int64  `json:"createdAt"`
	// MaxAgeAbsent distinguishes a legacy record that omitted maxAge from a
	// record that explicitly carried null. A numeric MaxAge takes precedence.
	MaxAgeAbsent bool `json:"-"`
	// ScopeForwardedSet preserves an explicit false. A true ScopeForwarded
	// is always encoded, including for records constructed by older callers.
	ScopeForwardedSet bool `json:"-"`
}

// pendingWire overrides just the fields whose absence changes callback policy.
type pendingFields AuthRequestRecord

type pendingWire struct {
	pendingFields
	MaxAge         json.RawMessage `json:"maxAge,omitempty"`
	ScopeForwarded json.RawMessage `json:"scopeForwarded,omitempty"`
}

func (p AuthRequestRecord) MarshalJSON() ([]byte, error) {
	w := pendingWire{pendingFields: pendingFields(p)}
	if p.MaxAge != nil || !p.MaxAgeAbsent {
		w.MaxAge, _ = json.Marshal(p.MaxAge)
	}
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
	row.MaxAgeAbsent = w.MaxAge == nil
	if !row.MaxAgeAbsent {
		if err := json.Unmarshal(w.MaxAge, &row.MaxAge); err != nil {
			return err
		}
	}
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
