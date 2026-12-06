package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
)

// SigningKeyProvider returns one immutable snapshot containing current signing
// keys and any previous public keys retained for verification. A provider can
// reuse the same pointer until an actual rotation.
type SigningKeyProvider func(context.Context) (*SigningKeys, error)

func (p SigningKeyProvider) snapshot(ctx context.Context) (*SigningKeys, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	keys, err := p(ctx)
	if err != nil {
		return nil, err
	}
	if keys == nil || len(keys.keys) == 0 {
		return nil, errors.New("signing key provider returned no current keys")
	}
	return keys, nil
}

// PublicJWKS returns an owned JSON copy of the public verification keys.
func (k *SigningKeys) PublicJWKS() json.RawMessage { return bytes.Clone(k.public) }

// NewKeyedAuthorizationServer resolves keys once per request, before any grant
// or store operation. Build must bind the given snapshot to the server and
// reuse its persistent services. A failed load or build refuses the request.
func NewKeyedAuthorizationServer(provider SigningKeyProvider, build func(*SigningKeys) (*AuthorizationServer, error)) (AuthorizationServerResolver, error) {
	if provider == nil || build == nil {
		return nil, errors.New("key provider and server builder are required")
	}
	var mu sync.Mutex
	var last *SigningKeys
	var server *AuthorizationServer
	return func(ctx context.Context, _ *http.Request) (*AuthorizationServer, error) {
		keys, err := provider.snapshot(ctx)
		if err != nil {
			return nil, err
		}
		mu.Lock()
		defer mu.Unlock()
		if keys == last {
			return server, nil
		}
		next, err := build(keys)
		if err != nil {
			return nil, err
		}
		if next == nil || next.options.SigningKeys != keys {
			return nil, errors.New("issuer must use the supplied signing key snapshot")
		}
		last, server = keys, next
		return next, nil
	}, nil
}
