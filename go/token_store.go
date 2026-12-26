package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// Token contains one access credential and its optional refresh credential.
// Lookup exposes only the raw credential the caller presented.
type Token struct {
	AccessTokenRequest
	AccessToken             Secret
	Refresh                 *RefreshCredential
	Code                    Secret
	CodeVerifierHash, Nonce string
	// ExchangedFrom is the hex SHA-256 digest of a parent access token.
	ExchangedFrom string
	Claims        map[string]json.RawMessage
}

// RefreshCredential is the refresh token half of a stored token.
type RefreshCredential struct {
	// Scope retains the permissions approved for refresh. Absent on legacy
	// records, where the access scope is also the refresh scope.
	Scope                                 Scope
	Value                                 Secret
	FamilyID                              string
	ExpiresAt, FamilyCreatedAt, RotatedAt *time.Time
}

// TokenHint is a token_type_hint for revocation and introspection.
type TokenHint string

const (
	// AccessTokenHint hints an access token.
	AccessTokenHint TokenHint = "access_token"
	// RefreshTokenHint hints a refresh token.
	RefreshTokenHint TokenHint = "refresh_token"
)

// TokenReader looks up an access token. It returns (nil, nil) when the token is
// unknown.
type TokenReader interface {
	GetToken(context.Context, string) (*Token, error)
}

// TokenStore persists a complete access/refresh pair as one write. Returning
// (nil,nil) from a lookup means the value is unknown.
type TokenStore interface {
	TokenReader
	Save(context.Context, Token) error
	GetRefreshToken(context.Context, string) (*Token, error)
	GetRevokedRefreshToken(context.Context, string) (*Token, error)
	Revoke(context.Context, string, TokenHint) (bool, error)
	RevokeFamily(context.Context, string) (bool, error)
	RevokeByUser(context.Context, string) (bool, error)
}

// AuthorizationCode is an issued authorization code and the request it answers.
type AuthorizationCode struct {
	GrantSubject
	Actor *Actor
	// DPoPJKT is the RFC 9449 section 10 thumbprint, empty for an unbound code.
	// Stores must preserve it exactly through save and lookup.
	DPoPJKT string
	// RedirectURIOmitted records that the server selected the sole registered
	// literal RedirectURI. Exchange must preserve the original omission.
	RedirectURIOmitted                                       bool
	Code                                                     Secret
	RedirectURI, Challenge, ChallengeMethod, Nonce, Resource string
	Authentication                                           *AuthenticationContext
	ExpiresAt                                                time.Time
}

// DeviceAuthorization is a pending RFC 8628 device request.
type DeviceAuthorization struct {
	GrantSubject
	DeviceCode, UserCode Secret
	ExpiresAt            time.Time
	Interval             time.Duration
	Authorized, Denied   bool
	LastPolled           *time.Time
}

// DeviceKey distinguishes device-code and user-code indexes even when the two
// namespaces contain the same text. Its zero value identifies no record.
type DeviceKey struct {
	value string
	kind  uint8
}

// ByDeviceCode and ByUserCode build a lookup key. The empty string and
// [SecretPlaceholder] give the zero key, which finds nothing.
func ByDeviceCode(code string) DeviceKey { return deviceKey(code, 1) }

// ByUserCode builds a key that finds a device authorization by its user code.
func ByUserCode(code string) DeviceKey { return deviceKey(code, 2) }

func deviceKey(code string, kind uint8) DeviceKey {
	if code == "" || IsSecretPlaceholder(code) {
		return DeviceKey{}
	}
	return DeviceKey{code, kind}
}

// DeviceCode and UserCode expose the active key to external store adapters.
func (k DeviceKey) DeviceCode() (string, bool) {
	if k.kind == 1 {
		return k.value, true
	}
	return "", false
}

// UserCode returns the user code when the key looks up by user code.
func (k DeviceKey) UserCode() (string, bool) {
	if k.kind == 2 {
		return k.value, true
	}
	return "", false
}

// ExchangeKind identifies the outcome for the presented code.
type ExchangeKind uint8

const (
	// Exchanged reports that the store issued the token.
	Exchanged ExchangeKind = iota + 1
	// Claimed reports that another request already redeemed the code.
	Claimed
	// Refused reports that the store refused the code; Refusal holds the error.
	Refused
)

// CodeExchange is a store's answer to a code redemption.
type CodeExchange struct {
	Kind    ExchangeKind
	Token   *Token
	Refusal *Error
}

// SettleCodeExchange treats only a directly returned local OAuth error below
// 500 as a refusal. Wrapping the error reports an operational failure.
// It classifies the result of an adapter call before either
// grant applies spec/exchange.yaml. Refused tells the grant to consume the
// presented code. An operational failure preserves its cause and lets the
// grant return a public OAuth error. Only the store knows whether it committed.
func SettleCodeExchange(result CodeExchange, err error) (CodeExchange, error) {
	if err != nil {
		if refusal, ok := err.(*Error); ok && refusal != nil && !refusal.IsUpstream() {
			if refusal.StatusCode() < 500 {
				return CodeExchange{Kind: Refused, Refusal: refusal}, nil
			}
			return CodeExchange{}, refusal
		}
		return CodeExchange{}, ProtocolError(err)
	}
	switch result.Kind {
	case Exchanged:
		if result.Token != nil && result.Refusal == nil {
			return result, nil
		}
	case Claimed:
		if result.Token == nil && result.Refusal == nil {
			return result, nil
		}
	case Refused:
		if result.Refusal != nil && result.Token == nil {
			if result.Refusal.IsUpstream() {
				return CodeExchange{}, ProtocolError(result.Refusal)
			}
			if result.Refusal.StatusCode() >= 500 {
				return CodeExchange{}, result.Refusal
			}
			return result, nil
		}
	}
	return CodeExchange{}, ProtocolError(errors.New("invalid store exchange outcome"))
}

// AuthorizationCodeTokenStore requires an atomic claim-and-save and a
// linearizable revocation of the tokens and families issued from a code.
type AuthorizationCodeTokenStore interface {
	TokenStore
	ExchangeCode(context.Context, string, AuthorizationCode, Token) (CodeExchange, error)
	RevokeCode(ctx context.Context, code string, clientID, verifierHash *string) (bool, error)
}

// DeviceCodeTokenStore redeems device codes atomically.
type DeviceCodeTokenStore interface {
	TokenStore
	ExchangeDeviceCode(context.Context, string, DeviceAuthorization, Token) (CodeExchange, error)
}

// RefreshTokenStore rotates refresh tokens atomically and answers replay
// questions. Rotate makes the rotated-out tombstone, stamped with RotatedAt,
// visible no later than its claim, and a Revoke racing a Rotate of the same
// refresh token either removes it before the claim or answers false only once
// that tombstone is visible, so a caller that falls back to the tombstone can
// still revoke the family.
type RefreshTokenStore interface {
	TokenStore
	Rotate(ctx context.Context, current string, next Token) (bool, error)
	HasLiveRefreshToken(context.Context, string) (bool, error)
	IsWithinReplayGrace(context.Context, string, time.Duration) (bool, error)
}
