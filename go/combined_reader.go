package oauth2

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
)

// CombinedTokenReaderOptions routes JWT access tokens to local verification
// and other credentials to introspection. JWTTypes defaults to RFC 9068 at+jwt.
type CombinedTokenReaderOptions struct {
	JWT, Introspection TokenReader
	JWTTypes           []string
}

// CombinedTokenReader reads JWT access tokens locally and other tokens by
// introspection. Create one with NewCombinedTokenReader.
type CombinedTokenReader struct {
	jwt, introspection TokenReader
	types              map[string]bool
}

func normalizeJWTType(s string) string { return strings.TrimPrefix(strings.ToLower(s), "application/") }

// NewCombinedTokenReader requires both readers.
func NewCombinedTokenReader(o CombinedTokenReaderOptions) (*CombinedTokenReader, error) {
	if o.JWT == nil || o.Introspection == nil {
		return nil, errors.New("combined token reader requires both readers")
	}
	if o.JWTTypes == nil {
		o.JWTTypes = []string{"at+jwt"}
	}
	if len(o.JWTTypes) == 0 {
		return nil, errors.New("combined token reader requires at least one JWT type")
	}
	types := make(map[string]bool, len(o.JWTTypes))
	for _, typ := range o.JWTTypes {
		name := normalizeJWTType(typ)
		if name == "" {
			return nil, errors.New("empty access token type")
		}
		types[name] = true
	}
	return &CombinedTokenReader{o.JWT, o.Introspection, types}, nil
}

// GetToken uses the unverified header only to select a reader. Its answer is
// final, including a refusal, cancellation or verification error.
func (r *CombinedTokenReader) GetToken(ctx context.Context, access string) (*Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	reader := r.introspection
	header, parts, compact := strings.Cut(access, ".")
	if compact && strings.Count(parts, ".") == 1 {
		if len(header) > 65536 {
			return nil, nil
		}
		decoder := base64.RawURLEncoding
		if strings.HasSuffix(header, "=") {
			decoder = base64.URLEncoding
		}
		decoded, err := decoder.DecodeString(header)
		if err == nil {
			// Use the same duplicate-member protection as the verifier. An
			// ambiguous JOSE object must never fall back to another credential path.
			fields, parseErr := readMembers(decoded)
			if parseErr != nil && json.Valid(decoded) && bytes.HasPrefix(bytes.TrimSpace(decoded), []byte("{")) {
				return nil, nil
			}
			if parseErr == nil && r.types[normalizeJWTType(memberString(fields, "typ"))] {
				reader = r.jwt
			}
		}
	}
	if IsSecretPlaceholder(access) {
		return nil, nil
	}
	return reader.GetToken(ctx, access)
}
