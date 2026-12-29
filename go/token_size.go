package oauth2

import (
	"errors"
	"fmt"
	"maps"
	"strings"
)

const (
	// DefaultMaxIDTokenBytes is the default ID token size budget.
	DefaultMaxIDTokenBytes = 3900
	// DefaultMaxAccessTokenBytes is the default JWT access token size budget.
	DefaultMaxAccessTokenBytes = 7900
)

// TokenBudgets limits the compact signed credentials issued by the server.
// Zero selects the corresponding default. Opaque credentials have no JWT budget.
type TokenBudgets struct{ IDTokenBytes, AccessTokenBytes int }

func (b TokenBudgets) resolve() (TokenBudgets, error) {
	if b.IDTokenBytes < 0 || b.AccessTokenBytes < 0 {
		return b, errors.New("negative token size budget")
	}
	if b.IDTokenBytes == 0 {
		b.IDTokenBytes = DefaultMaxIDTokenBytes
	}
	if b.AccessTokenBytes == 0 {
		b.AccessTokenBytes = DefaultMaxAccessTokenBytes
	}
	return b, nil
}

// TokenSize is the encoded size of a token signed with Algorithm.
type TokenSize struct {
	Algorithm string
	Bytes     int
}

// ClientTokenSizes holds the sizes of a client's largest ID and access tokens.
type ClientTokenSizes struct{ IDToken, AccessToken *TokenSize }

// TokenSizeOptions describes the claims to measure with CheckClientTokenSizes.
type TokenSizeOptions struct {
	SigningKeys                      *SigningKeys
	Clock                            Clock
	Issuer, Subject, Audience        string
	Scope                            Scope
	IDTokenClaims, AccessTokenClaims map[string]any
	Budgets                          TokenBudgets
	SkipIDToken                      bool
}

// TokenSizeError reports a budget failure without exposing the credential.
type TokenSizeError struct {
	TokenSize
	Kind  string
	Limit int
}

// Error describes the budget failure.
func (e *TokenSizeError) Error() string {
	return fmt.Sprintf("%s %s is %d bytes and exceeds its %d byte budget", e.Algorithm, e.Kind, e.Bytes, e.Limit)
}

func (k *SigningKeys) signWithBudget(alg, typ string, claims map[string]any, limit int) (string, TokenSize, error) {
	compact, err := k.sign(alg, typ, claims)
	if err != nil {
		return "", TokenSize{}, err
	}
	if alg == "" {
		alg = k.algorithms[0]
	}
	size := TokenSize{Algorithm: alg, Bytes: len(compact)}
	if size.Bytes > limit {
		return "", size, &TokenSizeError{TokenSize: size, Kind: typ, Limit: limit}
	}
	return compact, size, nil
}

// CheckClientTokenSizes signs representative claims using the registered
// algorithms, including a nonce and DPoP thumbprint. Supply realistic claim
// sizes when checking a registration. Actual issuance also enforces the limits.
func CheckClientTokenSizes(client RegisteredClient, o TokenSizeOptions) (ClientTokenSizes, error) {
	var sizes ClientTokenSizes
	b, err := o.Budgets.resolve()
	if err != nil {
		return sizes, err
	}
	if o.Clock == nil || o.Issuer == "" || client.Client == nil || client.Client.ClientID() == "" {
		return sizes, errors.New("issuer, clock and client ID required")
	}
	if client.AccessTokenFormat != "" && client.AccessTokenFormat != "opaque" && client.AccessTokenFormat != "jwt" {
		return sizes, errors.New("unknown access token format")
	}
	now := o.Clock().Unix()
	id := client.Client.ClientID()
	subject := o.Subject
	if subject == "" {
		subject = "00000000-0000-0000-0000-000000000000"
	}
	padding := strings.Repeat("x", 43)
	if !o.SkipIDToken {
		claims := map[string]any{}
		maps.Copy(claims, o.IDTokenClaims)
		maps.Copy(claims, map[string]any{"sub": subject, "iss": o.Issuer, "aud": id, "iat": now, "exp": now + 3600, "nonce": padding, "auth_time": now})
		_, size, err := o.SigningKeys.signWithBudget(client.IDTokenAlgorithm, "JWT", claims, b.IDTokenBytes)
		if err != nil {
			return sizes, err
		}
		sizes.IDToken = &size
	}
	if client.AccessTokenFormat == "jwt" {
		aud := o.Audience
		if aud == "" {
			aud = id
		}
		claims := map[string]any{}
		maps.Copy(claims, o.AccessTokenClaims)
		maps.Copy(claims, map[string]any{"sub": subject, "iss": o.Issuer, "aud": aud, "client_id": id, "iat": now, "exp": now + 3600, "jti": padding, "cnf": map[string]string{"jkt": padding}})
		if o.Scope.Present() {
			claims["scope"] = o.Scope.String()
		}
		_, size, err := o.SigningKeys.signWithBudget(client.AccessTokenAlgorithm, "at+jwt", claims, b.AccessTokenBytes)
		if err != nil {
			return sizes, err
		}
		sizes.AccessToken = &size
	}
	return sizes, nil
}
