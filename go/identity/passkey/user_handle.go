package passkey

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// The protocol decoder maps an omitted userHandle, null and "" to the same
// byte slice. Retain the raw field until the credential owner's ID is known.
type assertionUserHandle struct {
	raw json.RawMessage
}

func readUserHandle(assertion []byte) (assertionUserHandle, error) {
	outer, err := jsonobject.Decode(assertion)
	if err != nil {
		return assertionUserHandle{}, ErrInvalid
	}
	fields, err := jsonobject.Decode(outer["response"])
	if err != nil {
		return assertionUserHandle{}, ErrInvalid
	}
	// The WebAuthn JSON decoder matches struct fields case-insensitively.
	// Refuse aliases so both decoders verify the same response and handle.
	for field := range outer {
		if field != "response" && strings.EqualFold(field, "response") {
			return assertionUserHandle{}, ErrInvalid
		}
	}
	for field := range fields {
		if field != "userHandle" && strings.EqualFold(field, "userHandle") {
			return assertionUserHandle{}, ErrInvalid
		}
	}
	return assertionUserHandle{raw: fields["userHandle"]}, nil
}

func (h assertionUserHandle) matches(userID string) bool {
	if h.raw == nil {
		return true
	}
	var handle *string
	if json.Unmarshal(h.raw, &handle) != nil || handle == nil {
		return false
	}
	return *handle == "" || *handle == base64.RawURLEncoding.EncodeToString([]byte(userID))
}
