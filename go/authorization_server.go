package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/udibo/oauth2/go/internal/formurl"
	"github.com/udibo/oauth2/go/internal/requesthost"
	"golang.org/x/net/http/httpguts"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ServerServices supplies one resolved set of dependencies to every grant.
// Grant types with atomic exchange operations also require their typed store.
type ServerServices struct {
	issuer             string
	signingKeys        *SigningKeys
	AuthorizationCodes AuthorizationCodeStore
	DeviceCodes        DeviceAuthorizationStore
	ResourcePolicy     ResourcePolicy
	RefreshTokens      RefreshTokenStore
	Clients            ServerClients
	Tokens             TokenStore
	Policy             TokenPolicy
	Generator          TokenGenerator
	Clock              Clock
}

// ServerGrant handles already authenticated requests for registered clients.
// The handler owns any grant-specific validation and atomic store operation.
type GrantRequest struct {
	// Request is the original HTTP request. Form contains the bounded,
	// validated token parameters. Direct grant callers may omit Request.
	Request        *http.Request
	parsedScope    *Scope
	supported      Scope
	prepareIDToken func(*Token) error
	Form           url.Values
	Confirmation   *Confirmation
}

// PrepareResponse signs and checks the response ID token before an atomic save.
// Built-in grants call this after setting the nonce and authentication context.
// Custom grants can call it before committing credentials.
func (r GrantRequest) PrepareResponse(t *Token) error {
	if t == nil {
		return errors.New("missing grant token")
	}
	if r.prepareIDToken == nil || t.User == nil || !t.Scope.Has("openid") {
		return nil
	}
	return r.prepareIDToken(t)
}

// RequestedScope returns the validated token request scope. A direct grant
// caller can supply the form without going through the HTTP handler.
func (r GrantRequest) RequestedScope() (Scope, error) {
	if r.parsedScope != nil {
		return *r.parsedScope, nil
	}
	return scopeParameter(r.Form)
}

// ServerGrant handles one grant type at the token endpoint. Exchange receives
// an authenticated client and returns the token to issue, or an *Error. A token
// bound to a DPoP key must already be saved in ServerServices.Tokens: the
// server reads it back and refuses it when the store lost the key.
type ServerGrant interface {
	GrantType() GrantType
	Exchange(context.Context, ServerServices, *AuthenticatedClient, GrantRequest) (*Token, error)
}

// ClientCredentialsGrant issues access tokens to confidential clients.
type ClientCredentialsGrant struct{ ResourcePolicy ResourcePolicy }

// GrantType returns ClientCredentialsGrantType.
func (ClientCredentialsGrant) GrantType() GrantType { return ClientCredentialsGrantType }

// Exchange issues an access token to a confidential client without a user.
func (g ClientCredentialsGrant) Exchange(ctx context.Context, s ServerServices, client *AuthenticatedClient, request GrantRequest) (*Token, error) {
	if client.Method == AuthNone {
		return nil, oauthFailure("invalid_client")
	}
	scope, err := request.RequestedScope()
	if err != nil {
		return nil, err
	}
	subject := GrantSubject{Client: client.Registration.Client, User: client.Registration.Owner, Scope: scope}
	if subject.User != nil {
		if err := validateUserID(ctx, s.Clients, subject.User); err != nil {
			return nil, err
		}
	}
	subject.Scope, err = ResolveGrantScope(ctx, s.Policy, subject)
	if err != nil {
		return nil, err
	}
	resource, err := acceptedResource(ctx, grantResourcePolicy(g.ResourcePolicy, s.ResourcePolicy), subject, "client_credentials", request.Form)
	if err != nil {
		return nil, err
	}
	tok, err := s.GenerateToken(ctx, AccessTokenRequest{GrantSubject: subject, Resource: resource, Confirmation: request.Confirmation}, TokenGenerationOptions{})
	if err != nil {
		return nil, err
	}
	if err = request.PrepareResponse(tok); err != nil {
		return nil, err
	}
	if err = s.Tokens.Save(ctx, *tok); err != nil {
		return nil, err
	}
	if err := checkStoredResource(ctx, s.Tokens, tok, resource); err != nil {
		return nil, err
	}
	return tok, nil
}

// AuthorizationServerOptions configures an AuthorizationServer. Issuer is the
// public issuer URL; each grant and endpoint is enabled by its own field.
type AuthorizationServerOptions struct {
	// Endpoints accepts origin-relative handler paths or absolute public URLs.
	// The application routes requests for those trusted URLs to this handler.
	Endpoints              map[ServerEndpoint]string
	OnRotatedOutRevocation func(context.Context, RefreshFamilyEvent)
	// IsPublicSuffix enables wildcard redirect registrations when configured.
	IsPublicSuffix func(string) bool
	SigningKeys    *SigningKeys
	TokenBudgets   TokenBudgets
	UserInfoClaims UserInfoClaims
	// UserClaims augments signed user tokens and, when UserInfoClaims is unset,
	// the UserInfo response. Its evidence belongs to the issued credential.
	UserClaims UserClaims
	// IntrospectionClaims runs only for authorized clients inspecting live tokens.
	IntrospectionClaims func(context.Context, *Token) (map[string]any, error)
	EndSession          EndSession
	HandleEndSession    EndSessionHandler
	// CanIntrospect authorizes a client to inspect a live token. By default
	// every confidential client may inspect any token, for separately
	// authorized resource servers; set it when ordinary client credentials can
	// reach the endpoint. Public clients are refused before it runs.
	CanIntrospect func(context.Context, *AuthenticatedClient, *Token, TokenHint) (bool, error)

	ProofPolicy         DPoPProofPolicy
	Replay              DPoPReplayStore
	Nonce               DPoPNoncePolicy
	Issuer              string
	Services            ServerServices
	AuthorizationCode   *AuthorizationCodeGrant
	DeviceCode          *DeviceCodeGrant
	RefreshToken        *RefreshTokenGrant
	ClientCredentials   *ClientCredentialsGrant
	Password            *PasswordGrant
	TokenExchange       *TokenExchangeGrant
	Extras              []ServerGrant
	ExtraGrantResponses map[GrantType]GrantResponseOptions
	Scopes              []string
	ClaimsSupported     []string
	ACRValues           []string
	ErrorFormat         ErrorFormat
	AllowLoopbackHTTP   bool
	// DiscoveryCacheControl is the Cache-Control of both metadata documents.
	// Empty selects no-store, because a resolver can answer differently per
	// request. Set a shared-cache policy only when the URL alone decides the
	// document.
	DiscoveryCacheControl string
	// Realm names the protection space in WWW-Authenticate challenges.
	// Empty selects "Service". It must be printable ASCII.
	Realm string
}

// AuthorizationServer serves the OAuth 2.0 and OpenID Connect endpoints. Create
// one with NewAuthorizationServer and mount it as an http.Handler.
type AuthorizationServer struct {
	routes          issuerRoutes
	scopes          Scope
	userInfoHandler http.Handler
	options         AuthorizationServerOptions
	grants          map[GrantType]ServerGrant
	order           []GrantType
}

// NewAuthorizationServer checks o and returns a server. It fails when the
// issuer or an endpoint URL is unsafe or the options conflict.
func NewAuthorizationServer(o AuthorizationServerOptions) (*AuthorizationServer, error) {
	if err := safeEndpoint(o.Issuer, o.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	issuer, _ := url.Parse(o.Issuer)
	if issuer.RawQuery != "" || issuer.ForceQuery {
		return nil, errors.New("issuer must not contain a query")
	}
	if o.EndSession != nil && o.HandleEndSession != nil {
		return nil, errors.New("configure only one end-session callback")
	}
	if o.DiscoveryCacheControl == "" {
		o.DiscoveryCacheControl = "no-store"
	}
	if o.Realm == "" {
		o.Realm = defaultRealm
	}
	for _, r := range o.Realm {
		if r < 32 || r > 126 {
			return nil, errors.New("realm must be printable ASCII")
		}
	}
	if !httpguts.ValidHeaderFieldValue(o.DiscoveryCacheControl) {
		return nil, errors.New("invalid discovery Cache-Control")
	}
	policy, err := o.ProofPolicy.snapshot(o.Replay, o.Nonce)
	if err != nil {
		return nil, err
	}
	o.ProofPolicy = policy
	budgets, err := o.TokenBudgets.resolve()
	if err != nil {
		return nil, err
	}
	o.TokenBudgets = budgets
	s := o.Services
	if s.Clock == nil || s.Clients == nil || s.Tokens == nil {
		return nil, errors.New("missing authorization server service")
	}
	if s.Policy == nil {
		s.Policy, _ = NewDefaultTokenPolicy(TokenPolicyOptions{Clock: s.Clock})
	}
	if o.SigningKeys != nil && len(o.SigningKeys.keys) == 0 {
		return nil, errors.New("empty issuer keys")
	}
	if s.Generator == nil {
		s.Generator = issuerTokenGenerator{keys: o.SigningKeys, issuer: o.Issuer, clock: s.Clock, clients: s.Clients, maxBytes: budgets.AccessTokenBytes, userClaims: o.UserClaims}
	}
	if o.RefreshToken == nil {
		s.RefreshTokens = nil
	}
	s.issuer = o.Issuer
	s.signingKeys = o.SigningKeys
	o.Services = s
	if o.ErrorFormat != OAuthFormat && o.ErrorFormat != ProblemDetailsFormat {
		return nil, errors.New("invalid error format")
	}
	o.Scopes = slices.Clone(o.Scopes)
	o.ClaimsSupported = slices.Clone(o.ClaimsSupported)
	o.ACRValues = slices.Clone(o.ACRValues)
	var supported Scope
	if o.Scopes != nil {
		var err error
		supported, err = NewScope(o.Scopes...)
		if err != nil {
			return nil, errors.New("invalid supported scope")
		}
	}
	routes, err := resolveIssuerRoutes(o.Issuer, o.Endpoints, o.AllowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	server := &AuthorizationServer{routes: routes, options: o, scopes: supported, grants: make(map[GrantType]ServerGrant)}
	if g := o.AuthorizationCode; g != nil {
		if s.AuthorizationCodes == nil || (g.Approve == nil) == (g.Authenticate == nil) || g.Consent != nil && g.Authenticate == nil {
			return nil, errors.New("authorization code grant requires an atomic code store and either Approve or Authenticate with optional Consent")
		}
		copied := *g
		if copied.IssueCode == nil {
			copied.IssueCode, _ = NewAuthorizationCodeIssuer(s.Clock, 0)
		}
		copied.ExtraChallengeMethods = maps.Clone(g.ExtraChallengeMethods)
		for name, transform := range copied.ExtraChallengeMethods {
			if name == "S256" || name == "" || transform == nil || strings.IndexFunc(name, func(r rune) bool { return r <= 0x20 || r >= 0x7f }) >= 0 {
				return nil, errors.New("invalid extra PKCE challenge method")
			}
		}
		server.options.AuthorizationCode = &copied
		server.grants[g.GrantType()] = copied
		server.order = append(server.order, g.GrantType())
	}
	if g := o.DeviceCode; g != nil {
		v := *g
		if s.DeviceCodes == nil || safeEndpoint(v.VerificationURI, o.AllowLoopbackHTTP) != nil {
			return nil, errors.New("device grant requires an atomic store and a verification URI")
		}
		if v.Interval == 0 {
			v.Interval = 5 * time.Second
		}
		if v.Lifetime < time.Second || v.Interval < time.Second || v.Lifetime%time.Second != 0 || v.Interval%time.Second != 0 {
			return nil, errors.New("set DeviceCodeGrant.Lifetime and Interval to positive whole seconds (use 30*time.Minute for the former lifetime default)")
		}
		server.options.DeviceCode = &v
		server.grants[v.GrantType()] = v
		server.order = append(server.order, v.GrantType())
	}
	if g := o.RefreshToken; g != nil {
		if g.ReplayGrace < 0 {
			return nil, errors.New("negative refresh replay grace")
		}
		if s.RefreshTokens == nil {
			return nil, errors.New("refresh grant requires an atomic rotation store")
		}
		v := *g
		v.ResourceIndicators = copyPtr(g.ResourceIndicators)
		server.grants[g.GrantType()] = v
		server.order = append(server.order, g.GrantType())
	}
	if o.ClientCredentials != nil {
		server.grants["client_credentials"] = *o.ClientCredentials
		server.order = append(server.order, "client_credentials")
	}
	if g := o.Password; g != nil {
		if g.Authenticate == nil {
			return nil, errors.New("password grant requires a credential verifier")
		}
		server.grants[g.GrantType()] = *g
		server.order = append(server.order, g.GrantType())
	}
	if g := o.TokenExchange; g != nil {
		if g.MaxActorDepth < 0 || g.MaxActorDepth > 8 {
			return nil, errors.New("invalid maximum token exchange actor depth")
		}
		if g.MayAct == nil {
			return nil, errors.New("token exchange requires a delegation policy")
		}
		server.grants[g.GrantType()] = *g
		server.order = append(server.order, g.GrantType())
	}
	for _, g := range o.Extras {
		if g == nil {
			return nil, errors.New("nil extra grant")
		}
		typ := g.GrantType()
		if !typ.IsExtension() {
			return nil, errors.New("extra grant requires a valid extension name")
		}
		if server.grants[typ] != nil {
			return nil, errors.New("duplicate grant type")
		}
		server.grants[typ] = g
		server.order = append(server.order, typ)
	}
	server.options.ExtraGrantResponses = maps.Clone(o.ExtraGrantResponses)
	for typ, opts := range server.options.ExtraGrantResponses {
		if !typ.IsExtension() || server.grants[typ] == nil {
			return nil, errors.New("response options require a registered extension grant")
		}
		if opts.IssuedTokenType != "" {
			u, err := url.Parse(opts.IssuedTokenType)
			if err != nil || !u.IsAbs() || strings.ContainsAny(opts.IssuedTokenType, " \t\r\n") {
				return nil, errors.New("issued token type must be an absolute URI")
			}
		}
		if opts.ValidateServices != nil {
			if err := opts.ValidateServices(s); err != nil {
				return nil, err
			}
		}
	}
	if o.SigningKeys != nil {
		var verifier *DPoPVerifier
		if o.Replay != nil {
			verifier = &DPoPVerifier{Clock: s.Clock, Replay: o.Replay, Nonce: o.Nonce, Policy: policy}
		}
		server.userInfoHandler = protectedHandler(s.Tokens, s.Clock, func(scope Scope) bool { return scope.Has("openid") }, http.HandlerFunc(server.userInfo), "", verifier, resourceProtection{requireUser: true, realm: quoteRealm(o.Realm), requiredScope: "openid", proofTarget: server.EndpointURL(EndpointUserInfo), format: o.ErrorFormat, formLimit: defaultMaxTokenBodyBytes})
	} else if o.endSessionEnabled() || o.UserInfoClaims != nil {
		return nil, errors.New("OpenID endpoints require signing keys")
	}
	return server, nil
}

// checkRequestHost keeps one spelling of a host reaching resolvers and hooks.
func checkRequestHost(r *http.Request) error {
	if requesthost.EndsInDot(r.Host) {
		e, _ := NewError(ErrorOptions{Code: "invalid_request", Message: "request host ends in a dot"})
		return e
	}
	return nil
}

// ServeHTTP routes a request to the endpoint configured for its path. It
// refuses a Host whose name ends in a dot with invalid_request.
func (s *AuthorizationServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := checkRequestHost(r); err != nil {
		w.Header().Set("Cache-Control", "no-store")
		_ = ProtocolError(err).Write(w, s.options.ErrorFormat)
		return
	}
	endpoint := s.routes.byPath[r.URL.EscapedPath()]
	if endpoint == EndpointAuthorization && s.options.AuthorizationCode != nil {
		s.authorize(w, r)
		return
	}
	if endpoint == EndpointUserInfo && s.userInfoHandler != nil {
		if r.Method != "GET" && r.Method != "POST" {
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(405)
			return
		}
		s.userInfoHandler.ServeHTTP(w, r)
		return
	}
	if endpoint == EndpointEndSession && s.options.endSessionEnabled() {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != "GET" && r.Method != "POST" {
			w.Header().Set("Allow", "GET, POST")
			w.WriteHeader(405)
			return
		}
		if err := s.logout(w, r); err != nil {
			_ = ProtocolError(err).Write(w, s.options.ErrorFormat)
		}
		return
	}
	if (endpoint == EndpointJWKS || endpoint == EndpointOIDCMetadata) && s.options.SigningKeys == nil {
		_ = oauthFailure("not_found").Write(w, s.options.ErrorFormat)
		return
	}
	if endpoint == EndpointJWKS {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(s.options.SigningKeys.public)
		return
	}
	if endpoint == EndpointMetadata || endpoint == EndpointOIDCMetadata {
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			w.WriteHeader(405)
			return
		}
		doc := map[string]any{"issuer": s.options.Issuer, "authorization_endpoint": s.EndpointURL(EndpointAuthorization), "token_endpoint": s.EndpointURL(EndpointToken), "introspection_endpoint": s.EndpointURL(EndpointIntrospection), "revocation_endpoint": s.EndpointURL(EndpointRevocation), "token_endpoint_auth_methods_supported": []string{"client_secret_basic", "client_secret_post", "none"}, "response_types_supported": []string{}}
		if s.options.DeviceCode != nil {
			doc["device_authorization_endpoint"] = s.EndpointURL(EndpointDeviceAuthorization)
		}
		if keys := s.options.SigningKeys; keys != nil {
			doc["userinfo_endpoint"] = s.EndpointURL(EndpointUserInfo)
			if s.options.endSessionEnabled() {
				doc["end_session_endpoint"] = s.EndpointURL(EndpointEndSession)
			}
			doc["jwks_uri"] = s.EndpointURL(EndpointJWKS)
			doc["subject_types_supported"] = []string{"public"}
			if len(keys.algorithms) > 0 {
				doc["id_token_signing_alg_values_supported"] = keys.algorithms
			}
		}
		if s.options.AuthorizationCode != nil {
			doc["request_parameter_supported"] = false
			doc["request_uri_parameter_supported"] = false
			doc["response_types_supported"] = []string{"code"}
			doc["authorization_response_iss_parameter_supported"] = true
			doc["code_challenge_methods_supported"] = append([]string{"S256"}, slices.Sorted(maps.Keys(s.options.AuthorizationCode.ExtraChallengeMethods))...)
			doc["prompt_values_supported"] = []string{"none", "login", "consent"}
		}
		if s.options.Replay != nil {
			doc["dpop_signing_alg_values_supported"] = DPoPSigningAlgorithms()
		}
		if len(s.order) > 0 {
			doc["grant_types_supported"] = slices.Clone(s.order)
		}
		if len(s.options.ClaimsSupported) > 0 {
			doc["claims_supported"] = s.options.ClaimsSupported
		}
		if s.options.SigningKeys != nil && s.options.AuthorizationCode != nil && len(s.options.ACRValues) != 0 {
			doc["acr_values_supported"] = s.options.ACRValues
		}
		if scopes := s.scopes.Tokens(); len(scopes) > 0 {
			doc["scopes_supported"] = scopes
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", s.options.DiscoveryCacheControl)
		_ = json.NewEncoder(w).Encode(doc)
		return
	}
	if (endpoint != EndpointDeviceAuthorization || s.options.DeviceCode == nil) && endpoint != EndpointToken && endpoint != EndpointIntrospection && endpoint != EndpointRevocation {
		http.NotFound(w, r)
		return
	}
	if r.Method != "POST" {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	result, err := s.handle(w, r, endpoint)
	if err != nil {
		if r.Context().Err() != nil || errors.Is(err, context.Canceled) {
			return
		}
		e := ProtocolError(err)
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if e.StatusCode() == http.StatusUnauthorized && r.Header.Get("Authorization") != "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="`+quoteRealm(s.options.Realm)+`"`)
		}
		_ = e.Write(w, s.options.ErrorFormat)
		return
	}
	if result == nil {
		w.WriteHeader(200)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func (s *AuthorizationServer) handle(w http.ResponseWriter, r *http.Request, endpoint ServerEndpoint) (map[string]any, error) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" {
		return nil, oauthFailure("invalid_request")
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			e, _ := NewError(ErrorOptions{Code: "invalid_request", Status: http.StatusRequestEntityTooLarge})
			return nil, e
		}
		return nil, oauthFailure("invalid_request")
	}
	form := formurl.Values(string(raw))
	for name, values := range form {
		if len(values) != 1 && name != "resource" && !(name == "audience" && form.Get("grant_type") == string(TokenExchangeGrantType)) {
			return nil, oauthFailure("invalid_request")
		}
	}
	ctx := r.Context()
	services := s.options.Services
	client, err := AuthenticateClient(ctx, services.Clients, r.Header, form)
	if err != nil {
		return nil, err
	}
	if endpoint == EndpointDeviceAuthorization {
		return s.startDevice(ctx, client, form)
	}
	if endpoint == EndpointToken {
		if !form.Has("grant_type") {
			return nil, oauthFailure("invalid_request")
		}
		typ, err := ParseGrantType(form.Get("grant_type"))
		if err != nil {
			return nil, oauthFailure("unsupported_grant_type")
		}
		grant := s.grants[typ]
		if grant == nil {
			return nil, oauthFailure("unsupported_grant_type")
		}
		if !slices.Contains(client.Registration.GrantTypes, typ) {
			return nil, oauthFailure("unauthorized_client")
		}
		requested, err := scopeParameter(form)
		if err != nil {
			return nil, err
		}
		if s.scopes.Present() && !s.scopes.Contains(requested) {
			return nil, oauthFailure("invalid_scope")
		}
		proofs := r.Header.Values("DPoP")
		req := GrantRequest{Request: r, Form: form, parsedScope: &requested}
		if len(proofs) > 0 && s.options.Replay != nil {
			if len(proofs) != 1 {
				return nil, oauthFailure("invalid_dpop_proof")
			}
			verifier := DPoPVerifier{Clock: services.Clock, Replay: s.options.Replay, Nonce: s.options.Nonce, Policy: s.options.ProofPolicy}
			proof, err := verifier.VerifyProof(ctx, proofs[0], DPoPProofTarget{Method: "POST", URL: s.EndpointURL(EndpointToken), Client: client.Registration.Client})
			if err != nil {
				return nil, err
			}
			req.Confirmation = &Confirmation{Thumbprint: proof.Thumbprint}
		} else if client.Registration.RequireDPoP {
			return nil, oauthFailure("invalid_dpop_proof")
		}
		req.supported = s.scopes
		var preparedID, preparedSubject string
		issueID := typ == AuthorizationCodeGrantType || typ == DeviceCodeGrantType || typ == RefreshTokenGrantType || typ == PasswordGrantType || s.options.ExtraGrantResponses[typ].IssueIDToken
		if issueID && s.options.SigningKeys != nil {
			req.prepareIDToken = func(t *Token) error {
				if t.Client == nil || t.Client.ClientID() != client.Registration.Client.ClientID() {
					return errors.New("grant changed authenticated client")
				}
				sub, err := t.Subject()
				if err != nil {
					return err
				}
				id, err := s.idToken(ctx, t, client.Registration)
				if err != nil {
					return err
				}
				preparedID, preparedSubject = id, sub
				return nil
			}
		}
		tok, err := grant.Exchange(ctx, services, client, req)
		if err != nil {
			return nil, err
		}
		if tok == nil || tok.AccessToken.IsEmpty() {
			return nil, errors.New("grant returned no access token")
		}
		if req.Confirmation != nil && (tok.Confirmation == nil || *req.Confirmation != *tok.Confirmation) {
			_, err := services.Tokens.Revoke(ctx, tok.AccessToken.Expose(), AccessTokenHint)
			return nil, bindingLost("grant discarded requested DPoP binding", err)
		}
		if typ != TokenExchangeGrantType {
			if err := checkStoredBinding(ctx, services.Tokens, tok, typ); err != nil {
				return nil, err
			}
		}
		result := map[string]any{"access_token": tok.AccessToken.Expose(), "token_type": "Bearer"}
		if typ == TokenExchangeGrantType {
			result["issued_token_type"] = AccessTokenType
		} else if issued := s.options.ExtraGrantResponses[typ].IssuedTokenType; issued != "" {
			result["issued_token_type"] = issued
		}
		if tok.Confirmation != nil {
			result["token_type"] = "DPoP"
		}
		if tok.Scope.Present() && tok.Scope.String() != "" {
			result["scope"] = tok.Scope.String()
		}
		if tok.ExpiresAt != nil {
			result["expires_in"] = max(int64(0), tok.ExpiresAt.Unix()-services.Clock().Unix())
		}
		if tok.Refresh != nil {
			result["refresh_token"] = tok.Refresh.Value.Expose()
		}
		if req.prepareIDToken != nil && tok.User != nil && tok.Scope.Has("openid") {
			if preparedID == "" {
				if err := req.PrepareResponse(tok); err != nil {
					return nil, err
				}
			}
			if tok.User.UserID() != preparedSubject || tok.Client == nil || tok.Client.ClientID() != client.Registration.Client.ClientID() {
				return nil, errors.New("stored grant changed the signed identity")
			}
			result["id_token"] = preparedID
		}
		return result, nil
	}
	if endpoint == EndpointIntrospection && client.Method == AuthNone {
		return nil, oauthFailure("invalid_client")
	}
	value := form.Get("token")
	if value == "" {
		return nil, oauthFailure("invalid_request")
	}
	if IsSecretPlaceholder(value) {
		if endpoint == EndpointRevocation {
			return nil, nil
		}
		return map[string]any{"active": false}, nil
	}
	result, err := s.tokenStatus(ctx, client, value, endpoint)
	if err == nil {
		return result, nil
	}
	if failure := fixedServiceError(ctx, err, ""); failure != nil {
		return nil, failure
	}
	if endpoint == EndpointRevocation {
		return nil, nil
	}
	return map[string]any{"active": false}, nil
}

func (s *AuthorizationServer) tokenStatus(ctx context.Context, client *AuthenticatedClient, value string, endpoint ServerEndpoint) (map[string]any, error) {
	services := s.options.Services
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
	if endpoint == EndpointRevocation {
		if tok != nil && !owned {
			return nil, nil
		}
		return nil, s.revoke(ctx, client.Registration.Client, tok, value, hint)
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
		if tok.Refresh.Scope.Present() {
			view := *tok
			view.Scope = tok.Refresh.Scope
			tok = &view
		}
	}
	if StoredExpired(services.Clock(), expiry, 0) {
		return map[string]any{"active": false}, nil
	}
	allowed := true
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
		if named, ok := tok.User.(Usernamer); ok && named.Username() != "" {
			result["username"] = named.Username()
		}
	}
	if tok.Scope.String() != "" {
		result["scope"] = tok.Scope.String()
	}
	if tok.Resource != "" {
		result["aud"] = tok.Resource
	}
	if tok.Actor != nil {
		result["act"] = tok.Actor
	}
	if hook := s.options.IntrospectionClaims; hook != nil {
		snapshot, err := cloneToken(*tok)
		if err != nil {
			return nil, err
		}
		extra, err := hook(ctx, &snapshot)
		if err != nil {
			return nil, err
		}
		for name, v := range extra {
			if _, set := result[name]; set || name == "act" || name == "cnf" || tok.User == nil && (name == "username" || name == "sub") {
				continue
			}
			result[name] = v
		}
	}
	return result, nil
}

// revoke also recognizes an old refresh credential after rotation. A live
// refresh credential continues to revoke the entire bound family atomically.
func (s *AuthorizationServer) revoke(ctx context.Context, client Client, live *Token, value string, hint TokenHint) error {
	store := s.options.Services.Tokens
	revoked := false
	if live != nil {
		if hint != RefreshTokenHint || live.Refresh == nil || live.Refresh.FamilyID == "" {
			_, err := store.Revoke(ctx, value, hint)
			return err
		}
		var err error
		revoked, err = store.RevokeFamily(ctx, live.Refresh.FamilyID)
		if err != nil || s.options.OnRotatedOutRevocation == nil {
			return err
		}
	}
	spent, err := store.GetRevokedRefreshToken(ctx, value)
	if err != nil {
		return err
	}
	if spent == nil || spent.Client == nil || spent.Client.ClientID() != client.ClientID() || spent.Refresh == nil || spent.Refresh.RotatedAt == nil || spent.Refresh.FamilyID == "" {
		return nil
	}
	if live == nil {
		revoked, err = store.RevokeFamily(ctx, spent.Refresh.FamilyID)
		if err != nil {
			return err
		}
	}
	emitGrantEvent(ctx, s.options.OnRotatedOutRevocation, RefreshFamilyEvent{FamilyID: spent.Refresh.FamilyID, Client: spent.Client, User: spent.User, FamilyRevoked: revoked})
	return nil
}
