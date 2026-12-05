package oauth2

import (
	"encoding/json"
	"errors"
)

// GrantType is a case-sensitive OAuth grant name. Its six named constants
// identify built-in grants. ParseGrantType also accepts extension grant names.
type GrantType string

const (
	AuthorizationCodeGrantType GrantType = "authorization_code"
	DeviceCodeGrantType        GrantType = "urn:ietf:params:oauth:grant-type:device_code"
	RefreshTokenGrantType      GrantType = "refresh_token"
	ClientCredentialsGrantType GrantType = "client_credentials"
	PasswordGrantType          GrantType = "password"
	TokenExchangeGrantType     GrantType = "urn:ietf:params:oauth:grant-type:token-exchange"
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

func (g GrantType) MarshalText() ([]byte, error) {
	if _, err := ParseGrantType(string(g)); err != nil {
		return nil, err
	}
	return []byte(g), nil
}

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
