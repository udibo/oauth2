package oauth2

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"slices"

	jose "github.com/go-jose/go-jose/v4"
)

// UserInfoClaims returns the claims the application allows for the granted
// scopes. The issuer always supplies sub from the authenticated user's ID.
type UserInfoClaims func(context.Context, User, Scope) (map[string]any, error)

// UserClaims returns application claims for this user, scope, client and recorded
// authentication event. The server owns protocol claims and snapshots evidence.
type UserClaims func(context.Context, GrantSubject, *AuthenticationContext) (map[string]any, error)

// EndSession ends the current browser session only if it belongs to subject.
// The subject comes from an ID token verified by this issuer.
type EndSession func(context.Context, *http.Request, string) error

func (s *AuthorizationServer) userInfo(w http.ResponseWriter, r *http.Request) {
	t, _ := RequestToken(r.Context())
	if t.User == nil || (t.Resource != "" && t.Resource != s.EndpointURL(EndpointUserInfo)) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		_ = oauthFailure("invalid_token").Write(w, s.options.ErrorFormat)
		return
	}
	claims := map[string]any{}
	var extra map[string]any
	var err error
	if f := s.options.UserInfoClaims; f != nil {
		extra, err = f(r.Context(), t.User, t.Scope)
	} else if f := s.options.UserClaims; f != nil {
		extra, err = f(r.Context(), t.GrantSubject, copyAuth(t.Authentication))
	}
	if err != nil {
		_ = ProtocolError(err).Write(w, s.options.ErrorFormat)
		return
	}
	maps.Copy(claims, extra)
	claims["sub"] = t.User.UserID()
	data, err := json.Marshal(claims)
	if err != nil {
		_ = ProtocolError(err).Write(w, s.options.ErrorFormat)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

func (s *AuthorizationServer) logout(w http.ResponseWriter, r *http.Request) error {
	q, err := authorizationParameters(w, r)
	if err != nil {
		return oauthFailure("invalid_request")
	}
	for _, v := range q {
		if len(v) != 1 {
			return oauthFailure("invalid_request")
		}
	}
	var algorithms []jose.SignatureAlgorithm
	for _, key := range s.options.SigningKeys.verification.Keys {
		alg := jose.SignatureAlgorithm(key.Algorithm)
		if !slices.Contains(algorithms, alg) {
			algorithms = append(algorithms, alg)
		}
	}
	hint, err := jose.ParseSignedCompact(q.Get("id_token_hint"), algorithms)
	if err != nil || len(hint.Signatures) != 1 {
		return oauthFailure("invalid_request")
	}
	hdr := hint.Signatures[0].Protected
	if hdr.ExtraHeaders["typ"] != "JWT" {
		return oauthFailure("invalid_request")
	}
	keys := s.options.SigningKeys.verification.Keys
	idx := slices.IndexFunc(keys, func(k jose.JSONWebKey) bool { return k.KeyID == hdr.KeyID && k.Algorithm == hdr.Algorithm })
	if idx < 0 {
		return oauthFailure("invalid_request")
	}
	payload, err := hint.Verify(keys[idx].Key)
	if err != nil {
		return oauthFailure("invalid_request")
	}
	fields, err := readMembers(payload)
	if err != nil || memberString(fields, "iss") != s.options.Issuer {
		return oauthFailure("invalid_request")
	}
	id, subject := memberString(fields, "aud"), memberString(fields, "sub")
	now := s.options.Services.Clock()
	if JWTExpired(now, fields["exp"], 0, true) || subject == "" || id == "" || q.Has("client_id") && q.Get("client_id") != id {
		return oauthFailure("invalid_request")
	}
	reg, err := lookupRegistration(r.Context(), s.options.Services.Clients, id)
	if err != nil {
		return err
	}
	if reg == nil || reg.Client == nil || reg.Client.ClientID() != id {
		return oauthFailure("invalid_request")
	}
	var target *url.URL
	if q.Has("post_logout_redirect_uri") {
		raw := q.Get("post_logout_redirect_uri")
		if !slices.Contains(reg.PostLogoutRedirectURIs, raw) || safeEndpoint(raw, s.options.AllowLoopbackHTTP) != nil {
			return oauthFailure("invalid_request")
		}
		target, _ = url.Parse(raw)
		fixed, err := url.ParseQuery(target.RawQuery)
		if err != nil || fixed.Has("state") {
			return oauthFailure("invalid_request")
		}
		if q.Has("state") {
			fixed.Set("state", q.Get("state"))
			target.RawQuery = fixed.Encode()
		}
	}
	if err := s.options.EndSession(r.Context(), r, subject); err != nil {
		return err
	}
	if target != nil {
		w.Header().Set("Location", target.String())
		w.WriteHeader(302)
	} else {
		w.WriteHeader(204)
	}
	return nil
}
