package oauth2

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"

	jose "github.com/go-jose/go-jose/v4"
)

// SignJWT signs a JSON claims object using one configured current key. An
// empty algorithm selects the default key; an empty typ selects JWT.
func (k *SigningKeys) SignJWT(algorithm, typ string, claims map[string]any) (string, error) {
	if claims == nil {
		return "", errors.New("missing JWT claims object")
	}
	if typ == "" {
		typ = "JWT"
	}
	return k.sign(algorithm, typ, claims)
}

// JWTVerificationOptions controls VerifyJWT.
type JWTVerificationOptions struct {
	Clock Clock
	// Type, when set, must match the protected typ (case insensitive).
	Type string
	// RequireExpiry is used for ID tokens and other exp-bearing profiles.
	RequireExpiry bool
}

// VerifyJWT checks a compact signature with a trusted public key and checks
// exp when present. Access-token types always require exp. Higher-level
// clients and resource readers also enforce issuer, audience, nbf and token
// use; check nbf yourself when calling this directly for another profile
// (conformance/vectors/jws.json pins this split in every language).
// A malformed or invalid token returns nil claims and a nil error.
func VerifyJWT(compact string, key jose.JSONWebKey, o JWTVerificationOptions) (map[string]json.RawMessage, error) {
	return verifyJWT(compact, key, o, "")
}

// Only a token exchange grant can name an issuer whose signed subject may
// omit exp. Verify the signature before relying on the issuer claim.
func verifyJWT(compact string, key jose.JSONWebKey, o JWTVerificationOptions, allowMissingExpiryForIssuer string) (map[string]json.RawMessage, error) {
	if o.Clock == nil {
		return nil, errors.New("JWT verification requires a clock")
	}
	alg := key.Algorithm
	if alg == "" {
		if matchesJWK(&key, "RS256") {
			alg = "RS256"
		} else if matchesJWK(&key, "ES256") {
			alg = "ES256"
		}
	}
	if !slices.Contains(SigningAlgorithms(), alg) || !matchesJWK(&key, alg) {
		return nil, errors.New("unsupported JWT verification key")
	}
	if !canonicalCompactJWS(compact) {
		return nil, nil
	}
	fields := compactHeader(compact)
	if fields == nil || memberString(fields, "alg") != alg {
		return nil, nil
	}
	typ := memberString(fields, "typ")
	if fields["typ"] != nil && typ == "" || o.Type != "" && !strings.EqualFold(typ, o.Type) {
		return nil, nil
	}
	if fields["kid"] != nil && (memberString(fields, "kid") == "" || key.KeyID != "" && memberString(fields, "kid") != key.KeyID) {
		return nil, nil
	}
	sig, err := jose.ParseSignedCompact(compact, []jose.SignatureAlgorithm{jose.SignatureAlgorithm(alg)})
	if err != nil {
		return nil, nil
	}
	payload, err := sig.Verify(key.Key)
	if err != nil {
		return nil, nil
	}
	claims, err := readMembers(payload)
	// Test for a nonblank name using spec/text.yaml, but compare the original issuer.
	allowMissing := strings.ContainsFunc(allowMissingExpiryForIssuer, func(r rune) bool {
		return r != '\ufeff' && (r == '\u0085' || !unicode.IsSpace(r))
	}) && memberString(claims, "iss") == allowMissingExpiryForIssuer
	required := o.RequireExpiry || normalizeJWTType(typ) == "at+jwt" && !allowMissing
	if err != nil || JWTExpired(o.Clock(), claims["exp"], 0, required) {
		return nil, nil
	}
	return claims, nil
}

// compactHeader checks the protected envelope before selecting a trusted key.
// Its values are unverified until the selected key checks the signature.
func compactHeader(compact string) map[string]json.RawMessage {
	if len(compact) > 65536 || strings.ContainsAny(compact, "\r\n") || strings.Count(compact, ".") != 2 {
		return nil
	}
	part, _, _ := strings.Cut(compact, ".")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(part)
	if err != nil {
		return nil
	}
	header, err := readMembers(raw)
	if err != nil || header["crit"] != nil || header["b64"] != nil {
		return nil
	}
	return header
}
