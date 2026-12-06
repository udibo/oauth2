package oauth2

import "slices"

// GrantSettings controls refresh issuance for initial user grants. A zero
// value allows refresh only when the server and client have enabled it.
type GrantSettings struct{ DisableRefresh bool }

func (g GrantSettings) allowsRefresh(s ServerServices, c *AuthenticatedClient) bool {
	return !g.DisableRefresh && s.RefreshTokens != nil && slices.Contains(c.Registration.GrantTypes, RefreshTokenGrantType)
}

// GrantResponseOptions describes an extension grant's response. An ID token
// requires an actual user authentication, the openid scope, and signing keys.
// ValidateServices runs at server construction before the grant can be used.
type GrantResponseOptions struct {
	IssueIDToken     bool
	IssuedTokenType  string
	ValidateServices func(ServerServices) error
}

func grantResourcePolicy(local, shared ResourcePolicy) ResourcePolicy {
	if local != nil {
		return local
	}
	return shared
}
