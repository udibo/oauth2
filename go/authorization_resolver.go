package oauth2

import (
	"context"
	"errors"
	"net/http"
)

// AuthorizationServerResolver selects one issuer and its services for the
// entire request. Resolve from trusted application configuration. A resolver
// may return an existing server or call NewAuthorizationServer with
// request-specific services and long-lived stores.
type AuthorizationServerResolver func(context.Context, *http.Request) (*AuthorizationServer, error)

// ServeHTTP invokes the resolver exactly once, before endpoint dispatch. A
// resolution failure goes through the ordinary OAuth error boundary.
func (resolve AuthorizationServerResolver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var s *AuthorizationServer
	err := checkRequestHost(r)
	if err == nil && resolve != nil {
		s, err = resolve(r.Context(), r)
	}
	if err == nil && s != nil {
		s.ServeHTTP(w, r)
		return
	}
	if err == nil {
		err = errors.New("authorization server resolver returned no server")
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = ProtocolError(err).Write(w, OAuthFormat)
}
