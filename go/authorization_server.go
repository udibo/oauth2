package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// ServerServices supplies one resolved set of dependencies to every grant.
// Grant types with atomic exchange operations also require their typed store.
type ServerServices struct {
	Clients   ServerClients
	Tokens    TokenStore
	Policy    TokenPolicy
	Generator TokenGenerator
	Clock     Clock
}

// ServerGrant handles already authenticated requests for registered clients.
// The handler owns any grant-specific validation and atomic store operation.
type GrantRequest struct {
	Form         url.Values
	Confirmation *Confirmation
}
type ServerGrant interface {
	GrantType() string
	Exchange(context.Context, ServerServices, *AuthenticatedClient, GrantRequest) (*Token, error)
}

// ClientCredentialsGrant issues user-less access tokens to confidential clients.
type ClientCredentialsGrant struct{}

func (ClientCredentialsGrant) GrantType() string { return "client_credentials" }
func (ClientCredentialsGrant) Exchange(ctx context.Context, s ServerServices, client *AuthenticatedClient, request GrantRequest) (*Token, error) {
	if client.Method == AuthNone {
		return nil, oauthFailure("invalid_client")
	}
	scope, err := ParseScope(request.Form.Get("scope"))
	if err != nil {
		return nil, err
	}
	subject := GrantSubject{Client: client.Registration.Client, Scope: scope}
	decision, err := s.Policy.AcceptedScope(ctx, subject)
	if err != nil {
		return nil, err
	}
	switch decision.Kind {
	case AcceptScope:
	case GrantScope:
		for _, v := range decision.Scope {
			if !slices.Contains(scope, v) {
				return nil, errors.New("policy expanded scope")
			}
		}
		subject.Scope = slices.Clone(decision.Scope)
	default:
		return nil, oauthFailure("invalid_scope")
	}
	expires, err := s.Policy.AccessTokenExpiresAt(ctx, subject)
	if err != nil {
		return nil, err
	}
	req := AccessTokenRequest{GrantSubject: subject, ExpiresAt: expires, Confirmation: request.Confirmation}
	value, err := s.Generator.GenerateAccessToken(ctx, req)
	if err != nil {
		return nil, err
	}
	if value == "" {
		return nil, errors.New("empty access token")
	}
	tok := &Token{AccessTokenRequest: req, AccessToken: value}
	if err = s.Tokens.Save(ctx, *tok); err != nil {
		return nil, err
	}
	return tok, nil
}

type AuthorizationServerOptions struct {
	// CanIntrospect authorizes a client to inspect a live token. By default a
	// client may inspect only its own tokens.
	CanIntrospect func(context.Context, *AuthenticatedClient, *Token, TokenHint) (bool, error)

	Replay            DPoPReplayStore
	Nonce             DPoPNoncePolicy
	Issuer            string
	Services          ServerServices
	ClientCredentials *ClientCredentialsGrant
	Extras            []ServerGrant
	Scopes            []string
	ErrorFormat       ErrorFormat
	AllowLoopbackHTTP bool
}

type AuthorizationServer struct {
	options AuthorizationServerOptions
	grants  map[string]ServerGrant
	order   []string
}

func NewAuthorizationServer(o AuthorizationServerOptions) (*AuthorizationServer, error) {
	if err := safeEndpoint(o.Issuer, o.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	issuer, _ := url.Parse(o.Issuer)
	if issuer.RawQuery != "" || issuer.ForceQuery {
		return nil, errors.New("issuer must not contain a query")
	}
	if o.Nonce != nil && o.Replay == nil {
		return nil, errors.New("nonce policy requires a replay store")
	}
	s := o.Services
	if s.Clock == nil || s.Clients == nil || s.Tokens == nil {
		return nil, errors.New("missing authorization server service")
	}
	if s.Policy == nil {
		s.Policy, _ = NewDefaultTokenPolicy(TokenPolicyOptions{Clock: s.Clock})
	}
	if s.Generator == nil {
		s.Generator = OpaqueTokenGenerator{}
	}
	o.Services = s
	if o.ErrorFormat != OAuthFormat && o.ErrorFormat != ProblemDetailsFormat {
		return nil, errors.New("invalid error format")
	}
	o.Scopes = slices.Clone(o.Scopes)
	for _, v := range o.Scopes {
		parsed, err := ParseScope(v)
		if err != nil || len(parsed) != 1 {
			return nil, errors.New("invalid supported scope")
		}
	}
	server := &AuthorizationServer{options: o, grants: make(map[string]ServerGrant)}
	if o.ClientCredentials != nil {
		server.grants["client_credentials"] = *o.ClientCredentials
		server.order = append(server.order, "client_credentials")
	}
	for _, g := range o.Extras {
		if g == nil {
			return nil, errors.New("nil extra grant")
		}
		typ := g.GrantType()
		switch typ {
		case "", "authorization_code", "urn:ietf:params:oauth:grant-type:device_code", "refresh_token", "client_credentials", "password", "urn:ietf:params:oauth:grant-type:token-exchange":
			return nil, errors.New("extra grant uses reserved grant type")
		}
		if server.grants[typ] != nil {
			return nil, errors.New("duplicate grant type")
		}
		server.grants[typ] = g
		server.order = append(server.order, typ)
	}
	return server, nil
}
func (s *AuthorizationServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if path == "/.well-known/oauth-authorization-server" {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		base := strings.TrimSuffix(s.options.Issuer, "/")
		doc := map[string]any{"issuer": s.options.Issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "introspection_endpoint": base + "/introspect", "revocation_endpoint": base + "/revoke", "grant_types_supported": append([]string{}, s.order...), "token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"}, "response_types_supported": []string{}, "request_parameter_supported": false, "request_uri_parameter_supported": false}
		if s.options.Replay != nil {
			doc["dpop_signing_alg_values_supported"] = []string{"ES256"}
		}
		if s.options.Scopes != nil {
			doc["scopes_supported"] = s.options.Scopes
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
		return
	}
	if path != "/token" && path != "/introspect" && path != "/revoke" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	result, err := s.handle(w, r)
	if err != nil {
		e := ProtocolError(err)
		if e.Code() == "invalid_client" {
			w.Header().Set("WWW-Authenticate", `Basic realm="oauth2"`)
		}
		_ = e.Write(w, s.options.ErrorFormat)
		return
	}
	if result == nil {
		w.WriteHeader(200)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *AuthorizationServer) handle(w http.ResponseWriter, r *http.Request) (map[string]any, error) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return nil, oauthFailure("invalid_request")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		return nil, oauthFailure("invalid_request")
	}
	form, err := url.ParseQuery(string(raw))
	if err != nil {
		return nil, oauthFailure("invalid_request")
	}
	for _, values := range form {
		if len(values) != 1 {
			return nil, oauthFailure("invalid_request")
		}
	}
	ctx := r.Context()
	services := s.options.Services
	client, err := AuthenticateClient(ctx, services.Clients, r.Header, form)
	if err != nil {
		return nil, err
	}
	if r.URL.Path == "/token" {
		typ := form.Get("grant_type")
		if typ == "" {
			return nil, oauthFailure("invalid_request")
		}
		grant := s.grants[typ]
		if grant == nil {
			return nil, oauthFailure("unsupported_grant_type")
		}
		if !slices.Contains(client.Registration.GrantTypes, typ) {
			return nil, oauthFailure("unauthorized_client")
		}
		if s.options.Scopes != nil {
			scopes, err := ParseScope(form.Get("scope"))
			if err != nil {
				return nil, err
			}
			for _, scope := range scopes {
				if !slices.Contains(s.options.Scopes, scope) {
					return nil, oauthFailure("invalid_scope")
				}
			}
		}
		if form.Has("dpop_jkt") || form.Has("resource") {
			return nil, oauthFailure("invalid_request")
		}
		proofs := r.Header.Values("DPoP")
		req := GrantRequest{Form: form}
		if len(proofs) > 0 {
			if len(proofs) != 1 || s.options.Replay == nil {
				return nil, oauthFailure("invalid_dpop_proof")
			}
			verifier := DPoPVerifier{Clock: services.Clock, Replay: s.options.Replay, Nonce: s.options.Nonce}
			jkt, err := verifier.Verify(ctx, proofs[0], "POST", strings.TrimSuffix(s.options.Issuer, "/")+"/token", "", "")
			if err != nil {
				return nil, err
			}
			req.Confirmation = &Confirmation{Thumbprint: jkt}
		} else if client.Registration.RequireDPoP {
			return nil, oauthFailure("invalid_dpop_proof")
		}
		tok, err := grant.Exchange(ctx, services, client, req)
		if err != nil {
			return nil, err
		}
		if tok == nil || tok.AccessToken == "" {
			return nil, errors.New("grant returned no access token")
		}
		result := map[string]any{"access_token": tok.AccessToken, "token_type": "Bearer"}
		if tok.Confirmation != nil {
			result["token_type"] = "DPoP"
		}
		if tok.Scope != nil {
			result["scope"] = strings.Join(tok.Scope, " ")
		}
		if tok.ExpiresAt != nil {
			result["expires_in"] = max(int64(0), tok.ExpiresAt.Unix()-services.Clock().Unix())
		}
		if tok.Refresh != nil {
			result["refresh_token"] = tok.Refresh.Value
		}
		return result, nil
	}
	if r.URL.Path == "/introspect" && client.Method == AuthNone {
		return nil, oauthFailure("invalid_client")
	}
	value := form.Get("token")
	if value == "" {
		return nil, oauthFailure("invalid_request")
	}
	tok, err := services.Tokens.GetToken(ctx, value)
	if err != nil {
		return nil, err
	}
	hint := AccessTokenHint
	if tok == nil {
		tok, err = services.Tokens.GetRefreshToken(ctx, value)
		hint = RefreshTokenHint
		if err != nil {
			return nil, err
		}
	}
	owned := tok != nil && tok.Client != nil && tok.Client.ClientID() == client.Registration.Client.ClientID()
	if r.URL.Path == "/revoke" {
		if owned {
			if hint == RefreshTokenHint && tok.Refresh != nil && tok.Refresh.FamilyID != "" {
				_, err = services.Tokens.RevokeFamily(ctx, tok.Refresh.FamilyID)
			} else {
				_, err = services.Tokens.Revoke(ctx, value, hint)
			}
		}
		return nil, err
	}
	if tok == nil || tok.Client == nil {
		return map[string]any{"active": false}, nil
	}
	expiry := tok.ExpiresAt
	if hint == RefreshTokenHint {
		if tok.Refresh == nil {
			return map[string]any{"active": false}, nil
		}
		expiry = tok.Refresh.ExpiresAt
	}
	if StoredExpired(services.Clock(), expiry, 0) {
		return map[string]any{"active": false}, nil
	}
	allowed := owned
	if s.options.CanIntrospect != nil {
		allowed, err = s.options.CanIntrospect(ctx, client, tok, hint)
		if err != nil {
			return nil, err
		}
	}
	if !allowed {
		return map[string]any{"active": false}, nil
	}
	result := map[string]any{"active": true, "client_id": tok.Client.ClientID(), "iss": s.options.Issuer}
	if hint == AccessTokenHint {
		result["token_type"] = "Bearer"
		if tok.Confirmation != nil {
			result["token_type"] = "DPoP"
			result["cnf"] = tok.Confirmation
		}
	}
	if expiry != nil {
		result["exp"] = expiry.Unix()
	}
	if tok.User != nil {
		result["sub"] = tok.User.UserID()
	}
	if tok.Scope != nil {
		result["scope"] = strings.Join(tok.Scope, " ")
	}
	if tok.Resource != "" {
		result["aud"] = tok.Resource
	}
	if tok.Actor != nil {
		result["act"] = tok.Actor
	}
	return result, nil
}
