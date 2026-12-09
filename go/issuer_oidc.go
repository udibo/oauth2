package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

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
		plain, _ := NewError(ErrorOptions{Code: "invalid_token"})
		w.Header().Set("WWW-Authenticate", bearerChallenge(quoteRealm(s.options.Realm), "invalid_token", plain.problem.Detail(), "", s.options.Replay != nil))
		_ = plain.Write(w, s.options.ErrorFormat)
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
	delete(claims, "act")
	if t.Actor != nil {
		claims["act"] = t.Actor
	}
	claims["sub"] = t.User.UserID()
	data, err := json.Marshal(claims)
	if err != nil {
		_ = ProtocolError(err).Write(w, s.options.ErrorFormat)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

// LogoutRequest describes the relying party and ID token verified for this request.
// LogoutHint is raw input for a chooser. Compare VerifiedSubject with the current
// browser session before ending it. An empty subject carries no identity.
type LogoutRequest struct {
	Client          Client
	VerifiedSubject string
	LogoutHint      *string
}

// LogoutResult supplies session-clearing headers and an optional application
// fallback. Refused suppresses both the headers and the relying party redirect.
type LogoutResult struct {
	Refused  bool
	Headers  http.Header
	Fallback string
}

// EndSessionHandler ends the user's session at the issuer for an RP-initiated
// logout request and says where to send the browser next.
type EndSessionHandler func(context.Context, *http.Request, LogoutRequest) (LogoutResult, error)

func (o AuthorizationServerOptions) endSessionEnabled() bool {
	return o.EndSession != nil || o.HandleEndSession != nil
}

// An expired ID token may identify an old session for interactive logout only.
// The strict EndSession callback continues to require a current token.
func (s *AuthorizationServer) logoutHint(raw string, strict bool) (string, []string) {
	if raw == "" {
		return "", nil
	}
	var algorithms []jose.SignatureAlgorithm
	for _, key := range s.options.SigningKeys.verification.Keys {
		alg := jose.SignatureAlgorithm(key.Algorithm)
		if !slices.Contains(algorithms, alg) {
			algorithms = append(algorithms, alg)
		}
	}
	hint, err := jose.ParseSignedCompact(raw, algorithms)
	if err != nil || !canonicalCompactJWS(raw) || len(hint.Signatures) != 1 {
		return "", nil
	}
	hdr := hint.Signatures[0].Protected
	typ, present := hdr.ExtraHeaders["typ"]
	typString, _ := typ.(string)
	if strict && typ != "JWT" || present && !strings.EqualFold("JWT", typString) {
		return "", nil
	}
	keys := s.options.SigningKeys.verification.Keys
	idx := slices.IndexFunc(keys, func(k jose.JSONWebKey) bool { return k.KeyID == hdr.KeyID && k.Algorithm == hdr.Algorithm })
	if !strict && hdr.KeyID == "" && s.options.SigningKeys.keys[0].Algorithm == hdr.Algorithm {
		idx = 0
	}
	if idx < 0 {
		return "", nil
	}
	payload, err := hint.Verify(keys[idx].Key)
	if err != nil {
		return "", nil
	}
	fields, err := readMembers(payload)
	if err != nil || memberString(fields, "iss") != s.options.Issuer {
		return "", nil
	}
	if _, ok := numericDate(fields["exp"]); !ok || strict && JWTExpired(s.options.Services.Clock(), fields["exp"], 0, true) {
		return "", nil
	}
	subject := memberString(fields, "sub")
	if id := memberString(fields, "aud"); id != "" {
		return subject, []string{id}
	}
	var ids []string
	if strict || json.Unmarshal(fields["aud"], &ids) != nil || slices.Contains(ids, "") {
		return "", nil
	}
	return subject, ids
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
	strict := s.options.EndSession != nil
	subject, ids := s.logoutHint(q.Get("id_token_hint"), strict)
	id := q.Get("client_id")
	if q.Has("client_id") && len(ids) > 0 && !slices.Contains(ids, id) {
		return oauthFailure("invalid_request")
	}
	if id == "" && len(ids) > 0 {
		id = ids[0]
	}
	var reg *RegisteredClient
	if id != "" {
		reg, err = lookupRegistration(r.Context(), s.options.Services.Clients, id)
		if err != nil {
			return err
		}
		if reg != nil && (reg.Client == nil || reg.Client.ClientID() != id) {
			return errors.New("inconsistent logout client registration")
		}
	}
	if strict && (subject == "" || reg == nil || len(ids) == 0) {
		return oauthFailure("invalid_request")
	}
	target := ""
	raw := q.Get("post_logout_redirect_uri")
	if reg != nil && raw != "" && slices.Contains(reg.PostLogoutRedirectURIs, raw) && safeRedirectURI(raw, s.options.AllowLoopbackHTTP) == nil {
		u, _ := url.Parse(raw)
		fixed, err := url.ParseQuery(u.RawQuery)
		if err == nil && !fixed.Has("state") {
			target = raw
			if q.Has("state") {
				fixed.Set("state", q.Get("state"))
				u.RawQuery = fixed.Encode()
				target = u.String()
			}
		}
	}
	var result LogoutResult
	if strict {
		if q.Has("post_logout_redirect_uri") && target == "" {
			return oauthFailure("invalid_request")
		}
		err = s.options.EndSession(r.Context(), r, subject)
	} else {
		request := LogoutRequest{VerifiedSubject: subject}
		if reg != nil {
			request.Client = reg.Client
		}
		if q.Has("logout_hint") {
			request.LogoutHint = new(q.Get("logout_hint"))
		}
		result, err = s.options.HandleEndSession(r.Context(), r, request)
	}
	if err != nil {
		return err
	}
	if result.Refused {
		target = ""
	}
	if target == "" && result.Fallback != "" {
		if !s.validLogoutFallback(result.Fallback) {
			return errors.New("invalid end-session fallback URL")
		}
		target = result.Fallback
	}
	if !result.Refused {
		for key, values := range result.Headers {
			if strings.EqualFold(key, "Location") || strings.EqualFold(key, "Cache-Control") || strings.EqualFold(key, "Referrer-Policy") {
				continue
			}
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
	}
	if target != "" {
		w.Header().Set("Location", target)
		w.WriteHeader(http.StatusFound)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
	return nil
}

// Fallbacks come from application code. Permit HTTPS endpoints or a local
// absolute path, including when a browser decodes escaped path separators.
func (s *AuthorizationServer) validLogoutFallback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || strings.ContainsAny(raw, "\\\r\n") {
		return false
	}
	if u.IsAbs() {
		return safeRedirectURI(raw, s.options.AllowLoopbackHTTP) == nil
	}
	return u.Host == "" && strings.HasPrefix(raw, "/") && !strings.HasPrefix(raw, "//") && !strings.HasPrefix(u.Path, "//") && !strings.Contains(u.Path, "\\")
}
