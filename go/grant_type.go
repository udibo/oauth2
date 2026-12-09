package oauth2

import (
	"encoding/json"
	"errors"
)

// GrantType is a case-sensitive OAuth grant name. Its six named constants
// identify built-in grants. ParseGrantType also accepts extension grant names.
type GrantType string

const (
	// AuthorizationCodeGrantType is the authorization code grant.
	AuthorizationCodeGrantType GrantType = "authorization_code"
	// DeviceCodeGrantType is the RFC 8628 device authorization grant.
	DeviceCodeGrantType GrantType = "urn:ietf:params:oauth:grant-type:device_code"
	// RefreshTokenGrantType is the refresh token grant.
	RefreshTokenGrantType GrantType = "refresh_token"
	// ClientCredentialsGrantType is the client credentials grant.
	ClientCredentialsGrantType GrantType = "client_credentials"
	// PasswordGrantType is the resource owner password grant.
	PasswordGrantType GrantType = "password"
	// TokenExchangeGrantType is the RFC 8693 token exchange grant.
	TokenExchangeGrantType GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
)

// ParseGrantType preserves every visible ASCII byte of a nonempty name.
func ParseGrantType(name string) (GrantType, error) {
	if name == "" {
		return "", errors.New("empty grant type")
	}
	for i := range len(name) {
		if name[i] < '!' || name[i] > '~' {
			return "", errors.New("grant type must contain only visible ASCII")
		}
	}
	return GrantType(name), nil
}

// IsExtension reports whether a valid name identifies an extension grant.
func (g GrantType) IsExtension() bool {
	switch g {
	case AuthorizationCodeGrantType, DeviceCodeGrantType, RefreshTokenGrantType, ClientCredentialsGrantType, PasswordGrantType, TokenExchangeGrantType:
		return false
	}
	_, err := ParseGrantType(string(g))
	return err == nil
}

// MarshalText returns the grant type's wire name.
func (g GrantType) MarshalText() ([]byte, error) {
	if _, err := ParseGrantType(string(g)); err != nil {
		return nil, err
	}
	return []byte(g), nil
}

// UnmarshalJSON decodes and validates a grant type string.
func (g *GrantType) UnmarshalJSON(raw []byte) error {
	var name string
	if err := json.Unmarshal(raw, &name); err != nil {
		return err
	}
	parsed, err := ParseGrantType(name)
	if err != nil {
		return err
	}
	*g = parsed
	return nil
}
