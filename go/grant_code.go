package oauth2

import (
	"context"
	"errors"
	"fmt"
	"github.com/udibo/oauth2/go/internal/formurl"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// AuthorizationCodeStore commits code consumption and token insertion together.
type AuthorizationCodeStore interface {
	AuthorizationCodeTokenStore
	SaveAuthorizationCode(context.Context, AuthorizationCode) error
	GetAuthorizationCode(context.Context, string) (*AuthorizationCode, error)
	ConsumeAuthorizationCode(context.Context, string) (bool, error)
}

// AuthorizationPrompt contains the request after client, redirect and protocol validation.
type AuthorizationPrompt struct {
	// Parameters contains a copy of the validated query and POST form for
	// application parameters, such as an organization selected at sign-in.
	Parameters        url.Values
	RedirectURI       string
	Resource          string
	Client            Client
	Scope             Scope
	Prompt, ACRValues []string
	MaxAgeSeconds     *int64
}

// AuthorizationApproval is returned by an application's login and consent handler.
// Scope is the approved subset. An empty scope grants no permissions.
type AuthorizationApproval struct {
	// Actor identifies the trusted delegate acting on behalf of the user.
	Actor *Actor
	// Reauthenticated records an active authentication for this request.
	Reauthenticated bool
	User            User
	Scope           Scope
	Authentication  *AuthenticationContext
}

// AuthorizationCodeIssuer prepares a code and deadline for an approved grant.
// The grant commits the resulting record through AuthorizationCodeStore.
type AuthorizationCodeIssuer func(context.Context, GrantSubject) (string, time.Time, error)

// NewAuthorizationCodeIssuer generates opaque codes with an injected clock.
// A zero lifetime selects the ten-minute protocol default.
func NewAuthorizationCodeIssuer(clock Clock, lifetime time.Duration) (AuthorizationCodeIssuer, error) {
	if clock == nil || lifetime < 0 || lifetime > 0 && lifetime < time.Millisecond {
		return nil, errors.New("authorization codes require a clock and a lifetime of at least a millisecond")
	}
	if lifetime == 0 {
		lifetime = 10 * time.Minute
	}
	return func(ctx context.Context, _ GrantSubject) (string, time.Time, error) {
		if err := ctx.Err(); err != nil {
			return "", time.Time{}, err
		}
		return randomCredential(), clock().Add(lifetime), nil
	}, nil
}

// AuthenticationResult identifies a signed-in user and their previous consent,
// or provides an HTTP response to continue signing in.
type AuthenticationResult struct {
	// Actor identifies the trusted delegate acting on behalf of the user.
	Actor           *Actor
	User            User
	AuthorizedScope Scope
	Authentication  *AuthenticationContext
	Reauthenticated bool
	Interaction     http.Handler
}

// ConsentResult approves the accepted scope, optionally narrows it, or
// supplies an interactive response. Its zero value refuses the request.
type ConsentResult struct {
	Approved    bool
	Scope       Scope
	Interaction http.Handler
}

// AuthorizationCodeGrant serves the authorization endpoint and redeems its
// codes at the token endpoint.
type AuthorizationCodeGrant struct {
	GrantSettings
	ResourcePolicy ResourcePolicy
	// Authenticate and Consent are the separate login and consent callbacks.
	// Use them in place of Approve. Without Consent, Authenticate must report
	// prior authorization for the accepted scope.
	Authenticate func(context.Context, *http.Request, AuthorizationPrompt) (AuthenticationResult, error)
	Consent      func(context.Context, *http.Request, AuthorizationPrompt, User, Scope) (ConsentResult, error)
	// IssueCode defaults to NewAuthorizationCodeIssuer with the server clock.
	IssueCode AuthorizationCodeIssuer
	OnReuse   func(context.Context, CodeReuseEvent)
	// ExtraChallengeMethods extends the default S256-only PKCE configuration.
	ExtraChallengeMethods ChallengeMethods
	// PKCEOptional lets a confidential OpenID Connect client use a nonce
	// instead of PKCE. The client must verify the nonce in the signed ID token
	// before using any token. A challenge always requires its verifier.
	PKCEOptional bool
	// Approve authenticates the resource owner and obtains their consent using
	// the application's session. It must respect the requested prompt modes.
	Approve func(context.Context, *http.Request, AuthorizationPrompt) (AuthorizationApproval, error)
}

// GrantType returns AuthorizationCodeGrantType.
func (AuthorizationCodeGrant) GrantType() GrantType { return AuthorizationCodeGrantType }

// SatisfiesAuthenticationRequest checks the evidence for prompt=login and
// max_age in whole seconds. ACR values are preferences, not evidence.
func SatisfiesAuthenticationRequest(request AuthorizationPrompt, outcome AuthorizationApproval, now time.Time) bool {
	age := request.MaxAgeSeconds
	if (slices.Contains(request.Prompt, "login") || age != nil && *age == 0) && !outcome.Reauthenticated {
		return false
	}
	if age == nil {
		return true
	}
	if *age < 0 || outcome.Authentication == nil || outcome.Authentication.AuthTime == nil {
		return false
	}
	auth := outcome.Authentication.AuthTime.Unix()
	current := now.Unix()
	if auth > current {
		return uint64(auth)-uint64(current) <= 60
	}
	return *age == 0 || uint64(current)-uint64(auth) <= uint64(*age)
}

func authenticationValues(raw string) []string {
	var values []string
	seen := make(map[string]bool)
	for v := range strings.SplitSeq(raw, " ") {
		if v != "" && !seen[v] {
			seen[v] = true
			values = append(values, v)
		}
	}
	return values
}

func validSubset(subset, superset []string) bool {
	for _, v := range subset {
		if !slices.Contains(superset, v) {
			return false
		}
	}
	return true
}

// ResolveGrantScope applies the policy decision for an initial grant.
// Grants derived from an existing approval must also enforce its scope ceiling.
func ResolveGrantScope(ctx context.Context, p TokenPolicy, sub GrantSubject) (Scope, error) {
	if p == nil {
		return Scope{}, errors.New("missing grant scope policy")
	}
	if err := ctx.Err(); err != nil {
		return Scope{}, err
	}
	d, err := p.AcceptedScope(ctx, sub)
	if err != nil {
		return Scope{}, err
	}
	switch d.Kind {
	case AcceptScope:
		return sub.Scope, nil
	case GrantScope:
		return d.Scope, nil
	default:
		return Scope{}, oauthFailure("invalid_scope")
	}
}

// A grant derived from previously approved permissions may only narrow them.
func approvedBoundScope(ctx context.Context, policy TokenPolicy, subject GrantSubject) (Scope, error) {
	granted, err := ResolveGrantScope(ctx, policy, subject)
	if err == nil && !subject.Scope.Contains(granted) {
		return Scope{}, oauthFailure("invalid_scope")
	}
	return granted, err
}

// authorizationParameters reads the query and bounded POST form together so
// repeated parameters across the two sources remain visible to validation.
func authorizationParameters(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	raw := r.URL.RawQuery
	if r.Method == http.MethodPost {
		mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || mt != "application/x-www-form-urlencoded" {
			return nil, oauthFailure("invalid_request")
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
		if err != nil {
			return nil, oauthFailure("invalid_request")
		}
		if raw != "" {
			raw += "&"
		}
		raw += string(body)
	}
	return formurl.Values(raw), nil
}

func (s *AuthorizationServer) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q, err := authorizationParameters(w, r)
	if err != nil || len(q["client_id"]) != 1 || len(q["redirect_uri"]) > 1 {
		_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
		return
	}
	reg, err := lookupRegistration(r.Context(), s.options.Services.Clients, q.Get("client_id"))
	if err != nil {
		if r.Context().Err() != nil || errors.Is(err, context.Canceled) {
			return
		}
		_ = ProtocolError(fixedServiceError(r.Context(), err, "invalid_client")).Write(w, s.options.ErrorFormat)
		return
	}
	if reg == nil || reg.Client == nil || reg.Client.ClientID() != q.Get("client_id") {
		_ = authorizationError("invalid_client", "unknown client").Write(w, s.options.ErrorFormat)
		return
	}
	if !slices.Contains(reg.GrantTypes, AuthorizationCodeGrantType) {
		_ = authorizationError("unauthorized_client", "client is not authorized to use the authorization_code grant type").Write(w, s.options.ErrorFormat)
		return
	}
	if len(reg.RedirectURIs) == 0 {
		_ = authorizationError("unauthorized_client", "no authorized redirect_uri").Write(w, s.options.ErrorFormat)
		return
	}
	redirect := q.Get("redirect_uri")
	if !q.Has("redirect_uri") {
		redirect = soleRegisteredRedirect(reg)
	}
	if safeRedirectURI(redirect, s.options.AllowLoopbackHTTP) != nil {
		_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
		return
	}
	if _, ok := MatchRedirectURI(reg.RedirectURIs, redirect, s.options.IsPublicSuffix); !ok {
		_ = authorizationError("unauthorized_client", "redirect_uri not authorized").Write(w, s.options.ErrorFormat)
		return
	}
	location, _ := url.Parse(redirect)
	fixed, err := url.ParseQuery(location.RawQuery)
	if err != nil || fixed.Has("code") || fixed.Has("state") || fixed.Has("iss") || fixed.Has("error") {
		_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
		return
	}
	// Never echo a duplicate response parameter or pick between two values.
	for name, v := range q {
		if len(v) != 1 && name != "resource" && !(name == "dpop_jkt" && s.options.Replay != nil) {
			_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
			return
		}
	}
	result, err := s.issueCode(r, reg, q, redirect)
	if err != nil {
		failure := ProtocolError(err)
		fixed.Set("error", failure.Code())
		if detail := failure.problem.Detail(); detail != "" {
			fixed.Set("error_description", detail)
		}
		if failure.uri != "" {
			fixed.Set("error_uri", failure.uri)
		}
	} else {
		if result.interaction != nil {
			w.Header().Set("Cache-Control", "no-store")
			result.interaction.ServeHTTP(w, r)
			return
		}
		fixed.Set("code", result.code)
	}
	if q.Get("state") != "" {
		fixed.Set("state", q.Get("state"))
	}
	fixed.Set("iss", s.options.Issuer)
	location.RawQuery = fixed.Encode()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Location", location.String())
	w.WriteHeader(http.StatusFound)
}

func soleRegisteredRedirect(reg *RegisteredClient) string {
	if len(reg.RedirectURIs) == 1 && !IsRedirectURIPattern(reg.RedirectURIs[0]) {
		return reg.RedirectURIs[0]
	}
	return ""
}

func authorizationError(code, message string) *Error {
	failure, _ := NewError(ErrorOptions{Code: code, Message: message})
	return failure
}

type authorizationResult struct {
	code        string
	interaction http.Handler
}

func interactionResult(prompt AuthorizationPrompt, handler http.Handler, silentError string) (authorizationResult, error) {
	if slices.Contains(prompt.Prompt, "none") {
		return authorizationResult{}, oauthFailure(silentError)
	}
	return authorizationResult{interaction: handler}, nil
}

func (p AuthorizationPrompt) clone() AuthorizationPrompt {
	params := make(url.Values, len(p.Parameters))
	for name, values := range p.Parameters {
		params[name] = slices.Clone(values)
	}
	p.Parameters = params
	p.Prompt = slices.Clone(p.Prompt)
	p.ACRValues = slices.Clone(p.ACRValues)
	p.MaxAgeSeconds = copyPtr(p.MaxAgeSeconds)
	return p
}

func (s *AuthorizationServer) issueCode(r *http.Request, reg *RegisteredClient, q url.Values, redirect string) (authorizationResult, error) {
	if !slices.Contains(reg.GrantTypes, "authorization_code") {
		return authorizationResult{}, oauthFailure("unauthorized_client")
	}
	if q.Has("request") {
		return authorizationResult{}, oauthFailure("request_not_supported")
	}
	if q.Has("request_uri") {
		return authorizationResult{}, oauthFailure("request_uri_not_supported")
	}
	if q.Get("state") == "" {
		return authorizationResult{}, authorizationError("invalid_request", "state required")
	}
	if q.Get("response_type") == "" {
		return authorizationResult{}, authorizationError("invalid_request", "response_type required")
	}
	if q.Get("response_type") != "code" {
		return authorizationResult{}, oauthFailure("unsupported_response_type")
	}
	if q.Has("response_mode") && q.Get("response_mode") != "query" {
		return authorizationResult{}, oauthFailure("invalid_request")
	}
	scope, err := scopeParameter(q)
	if err != nil {
		return authorizationResult{}, err
	}
	if s.scopes.Present() && !s.scopes.Contains(scope) {
		return authorizationResult{}, oauthFailure("invalid_scope")
	}
	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")
	if challenge == "" {
		if !s.options.AuthorizationCode.PKCEOptional {
			return authorizationResult{}, authorizationError("invalid_request", "code_challenge required (PKCE is required for this grant)")
		}
		if q.Has("code_challenge_method") || q.Has("code_challenge") || reg.Public ||
			!scope.Has("openid") || q.Get("nonce") == "" || s.options.SigningKeys == nil {
			return authorizationResult{}, oauthFailure("invalid_request")
		}
		method = ""
	} else {
		if !q.Has("code_challenge_method") {
			method = "S256"
		}
		if method == "" || s.options.AuthorizationCode.ExtraChallengeMethods.Lookup(method) == nil || !ValidCodeChallenge(challenge, method) {
			return authorizationResult{}, oauthFailure("invalid_request")
		}
	}
	prompt := authenticationValues(q.Get("prompt"))
	if !validSubset(prompt, []string{"none", "login", "consent"}) || slices.Contains(prompt, "none") && len(prompt) != 1 {
		return authorizationResult{}, oauthFailure("invalid_request")
	}
	var thumbprint string
	if s.options.Replay != nil && q.Has("dpop_jkt") {
		thumbprint = q.Get("dpop_jkt")
		if len(q["dpop_jkt"]) != 1 || !validCodeThumbprint(thumbprint) {
			return authorizationResult{}, authorizationError("invalid_request", "invalid dpop_jkt")
		}
	}
	var requestedResource string
	if grantResourcePolicy(s.options.AuthorizationCode.ResourcePolicy, s.options.Services.ResourcePolicy) != nil {
		if requestedResource, err = ResourceIndicator(q); err != nil {
			return authorizationResult{}, err
		}
	}
	authPrompt := AuthorizationPrompt{Parameters: q, RedirectURI: redirect, Resource: requestedResource, Client: reg.Client, Scope: scope, Prompt: prompt, ACRValues: authenticationValues(q.Get("acr_values"))}
	if raw := q.Get("max_age"); raw != "" {
		age, ok := parseMaxAge(raw)
		if !ok {
			return authorizationResult{}, oauthFailure("invalid_request")
		}
		authPrompt.MaxAgeSeconds = new(age)
	}
	if scope.Has("openid") && (s.options.SigningKeys == nil || reg.IDTokenAlgorithm != "" && !slices.Contains(s.options.SigningKeys.algorithms, reg.IDTokenAlgorithm)) {
		return authorizationResult{}, oauthFailure("invalid_scope")
	}
	grant := s.options.AuthorizationCode
	var approval AuthorizationApproval
	var previous Scope
	if grant.Authenticate != nil {
		auth, err := grant.Authenticate(r.Context(), r, authPrompt.clone())
		if err != nil {
			return authorizationResult{}, err
		}
		if auth.Interaction != nil {
			if auth.User != nil {
				return authorizationResult{}, errors.New("login returned both a user and an interaction")
			}
			return interactionResult(authPrompt, auth.Interaction, "login_required")
		}
		previous = auth.AuthorizedScope
		approval = AuthorizationApproval{User: auth.User, Actor: auth.Actor, Scope: scope, Reauthenticated: auth.Reauthenticated, Authentication: copyAuth(auth.Authentication)}
	} else {
		approval, err = grant.Approve(r.Context(), r, authPrompt.clone())
		if err != nil {
			return authorizationResult{}, err
		}
	}
	if approval.User == nil {
		return authorizationResult{}, oauthFailure("access_denied")
	}
	if !SatisfiesAuthenticationRequest(authPrompt, approval, s.options.Services.Clock()) {
		return authorizationResult{}, oauthFailure("login_required")
	}

	sub := GrantSubject{Client: reg.Client, User: approval.User, Scope: approval.Scope}
	if _, err = sub.Subject(); err != nil {
		return authorizationResult{}, err
	}
	other, err := lookupRegistration(r.Context(), s.options.Services.Clients, approval.User.UserID())
	if err != nil {
		return authorizationResult{}, err
	}
	if other != nil {
		return authorizationResult{}, errors.New("user ID collides with a registered client")
	}
	if !scope.Contains(sub.Scope) {
		return authorizationResult{}, errors.New("approval expanded scope")
	}
	sub.Scope, err = approvedBoundScope(r.Context(), s.options.Services.Policy, sub)
	if err != nil {
		return authorizationResult{}, err
	}
	if grant.Authenticate != nil && (slices.Contains(prompt, "consent") || !previous.Present() || !previous.Contains(sub.Scope)) {
		if grant.Consent == nil {
			return authorizationResult{}, oauthFailure("consent_required")
		}
		consent, err := grant.Consent(r.Context(), r, authPrompt.clone(), approval.User, sub.Scope)
		if err != nil {
			return authorizationResult{}, err
		}
		if consent.Interaction != nil {
			if consent.Approved || consent.Scope.Present() {
				return authorizationResult{}, errors.New("consent returned both a decision and an interaction")
			}
			return interactionResult(authPrompt, consent.Interaction, "consent_required")
		}
		if !consent.Approved {
			return authorizationResult{}, oauthFailure("access_denied")
		}
		if consent.Scope.Present() {
			if !sub.Scope.Contains(consent.Scope) {
				return authorizationResult{}, errors.New("consent expanded scope")
			}
			sub.Scope = consent.Scope
		}
	}
	resource, err := acceptedResource(r.Context(), grantResourcePolicy(grant.ResourcePolicy, s.options.Services.ResourcePolicy), sub, "authorization_code", q)
	if err != nil {
		return authorizationResult{}, err
	}
	code, err := s.saveApprovedCode(r.Context(), AuthorizationCode{DPoPJKT: thumbprint, Actor: approval.Actor, Resource: resource, GrantSubject: sub, RedirectURI: redirect, RedirectURIOmitted: !q.Has("redirect_uri"), Challenge: challenge, ChallengeMethod: method, Nonce: q.Get("nonce"), Authentication: approval.Authentication})
	if err != nil {
		return authorizationResult{}, err
	}
	return authorizationResult{code: code.Code.Expose()}, nil
}

// GenerateAuthorizationCode saves a code after a trusted application has
// authenticated the user and obtained consent for Scope. The server verifies
// the client's registration, PKCE, resource policy and scope ceiling. Supplied
// Code and ExpiresAt values are ignored in favor of the configured issuer.
func (s *AuthorizationServer) GenerateAuthorizationCode(ctx context.Context, approved AuthorizationCode) (*AuthorizationCode, error) {
	grant := s.options.AuthorizationCode
	if grant == nil || approved.Client == nil || approved.User == nil {
		return nil, errors.New("missing authorization grant, client or user")
	}
	reg, err := lookupRegistration(ctx, s.options.Services.Clients, approved.Client.ClientID())
	if err != nil {
		return nil, err
	}
	if reg == nil || reg.Client == nil || reg.Client.ClientID() != approved.Client.ClientID() || !slices.Contains(reg.GrantTypes, AuthorizationCodeGrantType) {
		return nil, oauthFailure("unauthorized_client")
	}
	if approved.Challenge == "" && reg.Public {
		return nil, oauthFailure("invalid_request")
	}
	if safeRedirectURI(approved.RedirectURI, s.options.AllowLoopbackHTTP) != nil || approved.RedirectURIOmitted && approved.RedirectURI != soleRegisteredRedirect(reg) {
		return nil, oauthFailure("invalid_request")
	}
	if _, ok := MatchRedirectURI(reg.RedirectURIs, approved.RedirectURI, s.options.IsPublicSuffix); !ok {
		return nil, oauthFailure("invalid_request")
	}
	approved.Client = reg.Client
	if _, err = approved.Subject(); err != nil {
		return nil, err
	}
	if err = validateUserID(ctx, s.options.Services.Clients, approved.User); err != nil {
		return nil, err
	}
	if s.scopes.Present() && !s.scopes.Contains(approved.Scope) {
		return nil, oauthFailure("invalid_scope")
	}
	if approved.Scope.Has("openid") && (s.options.SigningKeys == nil || reg.IDTokenAlgorithm != "" && !slices.Contains(s.options.SigningKeys.algorithms, reg.IDTokenAlgorithm)) {
		return nil, oauthFailure("invalid_scope")
	}
	approved.Scope, err = approvedBoundScope(ctx, s.options.Services.Policy, approved.GrantSubject)
	if err != nil {
		return nil, err
	}
	q := url.Values{}
	if approved.Resource != "" {
		q.Set("resource", approved.Resource)
	}
	approved.Resource, err = acceptedResource(ctx, grantResourcePolicy(grant.ResourcePolicy, s.options.Services.ResourcePolicy), approved.GrantSubject, AuthorizationCodeGrantType, q)
	if err != nil {
		return nil, err
	}
	return s.saveApprovedCode(ctx, approved)
}

func actorScope(scope Scope, actor *Actor) Scope {
	if actor == nil || !scope.Has("offline_access") {
		return scope
	}
	offline, _ := NewScope("offline_access")
	return scope.Difference(offline)
}

func validCodeThumbprint(value string) bool {
	return len(value) == 43 && canonicalBase64URL(value)
}

func (s *AuthorizationServer) saveApprovedCode(ctx context.Context, code AuthorizationCode) (*AuthorizationCode, error) {
	if code.DPoPJKT != "" && (s.options.Replay == nil || !validCodeThumbprint(code.DPoPJKT)) {
		return nil, oauthFailure("invalid_request")
	}
	expectedActor, err := copyActor(code.Actor)
	if err != nil {
		return nil, err
	}
	code.Actor, _ = copyActor(expectedActor)
	code.Scope = actorScope(code.Scope, expectedActor)

	grant := s.options.AuthorizationCode
	if code.Challenge == "" && code.ChallengeMethod == "" && grant.PKCEOptional {
		if !code.Scope.Has("openid") || code.Nonce == "" || s.options.SigningKeys == nil {
			return nil, oauthFailure("invalid_request")
		}
	} else {
		if code.ChallengeMethod == "" {
			code.ChallengeMethod = "S256"
		}
		if grant.ExtraChallengeMethods.Lookup(code.ChallengeMethod) == nil || !ValidCodeChallenge(code.Challenge, code.ChallengeMethod) || code.ChallengeMethod == "S256" && len(code.Challenge) != 43 {
			return nil, oauthFailure("invalid_request")
		}
	}
	value, expiry, err := grant.IssueCode(ctx, code.GrantSubject)
	if err != nil {
		return nil, err
	}
	if value == "" || StoredExpired(s.options.Services.Clock(), &expiry, 0) {
		return nil, errors.New("authorization code issuer returned an empty or expired code")
	}
	wrapped, err := NewSecret(value)
	if err != nil {
		return nil, fmt.Errorf("authorization code issuer: %w", err)
	}
	code.Code, code.ExpiresAt, code.Authentication = wrapped, expiry, copyAuth(code.Authentication)
	store := s.options.Services.AuthorizationCodes
	if err = store.SaveAuthorizationCode(ctx, code); err != nil {
		return nil, err
	}
	if code.DPoPJKT != "" || expectedActor != nil || code.Resource != "" || code.RedirectURIOmitted {
		saved, err := store.GetAuthorizationCode(ctx, code.Code.Expose())
		if err != nil {
			return nil, err
		}
		if saved == nil || saved.DPoPJKT != code.DPoPJKT || !sameActor(expectedActor, saved.Actor) || saved.Resource != code.Resource || saved.RedirectURI != code.RedirectURI || saved.RedirectURIOmitted != code.RedirectURIOmitted {
			_, err = store.ConsumeAuthorizationCode(ctx, code.Code.Expose())
			return nil, errors.Join(errors.New("authorization store lost a code binding"), err)
		}
	}
	return &code, nil
}

// Exchange redeems an authorization code, checking the client, redirect URI and
// PKCE verifier.
func (g AuthorizationCodeGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (*Token, error) {
	store := s.AuthorizationCodes
	value := r.Form.Get("code")
	if value == "" {
		return nil, oauthFailure("invalid_request")
	}
	if IsSecretPlaceholder(value) {
		return nil, oauthFailure("invalid_grant")
	}
	verifier := r.Form.Get("code_verifier")
	replay := func() error {
		id := c.Registration.Client.ClientID()
		var hash *string
		if c.Method == AuthNone {
			if verifier == "" {
				return nil
			}
			hash = new(digest(verifier))
		}
		revoked, err := store.RevokeCode(ctx, value, &id, hash)
		if err == nil && revoked {
			emitGrantEvent(ctx, g.OnReuse, CodeReuseEvent{CodeHash: digest(value), Client: c.Registration.Client})
		}
		return err
	}
	refused := func(cause error) (*Token, error) {
		consumed, err := store.ConsumeAuthorizationCode(ctx, value)
		if err != nil {
			return nil, err
		}
		if !consumed {
			if err = replay(); err != nil {
				return nil, err
			}
		}
		return nil, cause
	}
	code, err := store.GetAuthorizationCode(ctx, value)
	if err != nil {
		return nil, err
	}
	if code == nil {
		if err = replay(); err != nil {
			return nil, err
		}
		return nil, oauthFailure("invalid_grant")
	}
	if StoredExpired(s.Clock(), &code.ExpiresAt, 0) {
		return nil, oauthFailure("invalid_grant")
	}
	pkce := r.Form.Has("code_verifier") || code.Challenge != ""
	switch {
	case r.Form.Has("code_verifier") && !ValidVerifier(verifier):
		return refused(oauthFailure("invalid_request"))
	case code.Challenge != "" && !r.Form.Has("code_verifier"):
		return refused(authorizationError("invalid_request", "code_verifier required"))
	case !pkce && !g.PKCEOptional:
		return refused(authorizationError("invalid_request", "PKCE is required for this grant"))
	case !pkce && (c.Method == AuthNone || c.Method == "" || c.Registration.Public ||
		!code.Scope.Has("openid") || code.Nonce == "" || r.prepareIDToken == nil):
		return refused(oauthFailure("invalid_grant"))
	}
	redirectMatches := code.RedirectURI != "" && code.RedirectURI == r.Form.Get("redirect_uri")
	if code.RedirectURIOmitted {
		redirectMatches = code.RedirectURI != "" && code.RedirectURI == soleRegisteredRedirect(c.Registration) && !r.Form.Has("redirect_uri")
	}
	if code.User == nil || code.Client == nil || code.Client.ClientID() != c.Registration.Client.ClientID() || pkce && (code.Challenge == "" || !g.ExtraChallengeMethods.verify(verifier, code.Challenge, code.ChallengeMethod)) || !redirectMatches {
		return refused(oauthFailure("invalid_grant"))
	}
	if err := checkBoundResource(grantResourcePolicy(g.ResourcePolicy, s.ResourcePolicy) != nil, r.Form, code.Resource); err != nil {
		return refused(err)
	}
	if code.DPoPJKT != "" && (r.Confirmation == nil || r.Confirmation.Thumbprint != code.DPoPJKT) {
		return refused(oauthFailure("invalid_grant"))
	}
	sub := code.GrantSubject
	actor, err := copyActor(code.Actor)
	if err != nil {
		return refused(err)
	}
	sub.Scope = actorScope(sub.Scope, actor)
	t, err := s.GenerateToken(ctx, AccessTokenRequest{GrantSubject: sub, Actor: actor, Resource: code.Resource, Authentication: copyAuth(code.Authentication), Confirmation: r.Confirmation}, TokenGenerationOptions{AllowRefresh: actor == nil && g.allowsRefresh(s, c)})
	if err != nil {
		var overBudget *TokenSizeError
		if errors.As(err, &overBudget) {
			return nil, err
		}
		return refused(err)
	}
	if !pkce && !t.Scope.Has("openid") {
		return refused(oauthFailure("invalid_grant"))
	}
	t.Code = secret(value)
	if pkce {
		t.CodeVerifierHash = digest(verifier)
	}
	t.Nonce = code.Nonce
	if err := r.PrepareResponse(t); err != nil {
		return nil, err
	}
	outcome, err := SettleCodeExchange(store.ExchangeCode(ctx, value, *code, *t))
	if err != nil {
		return nil, err
	}
	switch outcome.Kind {
	case Claimed:
		if err = replay(); err != nil {
			return nil, err
		}
		return nil, oauthFailure("invalid_grant")
	case Refused:
		return refused(outcome.Refusal)
	default:
		saved := outcome.Token
		if saved.User == nil || saved.Client == nil || saved.User.UserID() != code.User.UserID() || saved.Client.ClientID() != c.Registration.Client.ClientID() || !sub.Scope.Contains(saved.Scope) || !pkce && !saved.Scope.Has("openid") || !sameActor(actor, saved.Actor) || actor != nil && saved.Refresh != nil || saved.Resource != code.Resource || r.Confirmation != nil && (saved.Confirmation == nil || *saved.Confirmation != *r.Confirmation) {
			id := c.Registration.Client.ClientID()
			_, err := store.RevokeCode(ctx, value, &id, nil)
			return nil, errors.Join(errors.New("exchange did not preserve the approved grant"), err)
		}
		if err := checkStoredResource(ctx, store, saved, code.Resource); err != nil {
			return nil, err
		}
		if actor != nil {
			read, err := store.GetToken(ctx, saved.AccessToken.Expose())
			if err != nil {
				return nil, err
			}
			if read == nil {
				return nil, oauthFailure("invalid_grant")
			}
			if !sameActor(read.Actor, actor) {
				_, err = store.Revoke(ctx, saved.AccessToken.Expose(), AccessTokenHint)
				return nil, errors.Join(errors.New("token store lost the actor binding"), err)
			}
		}
		saved.Nonce = code.Nonce
		return saved, nil
	}
}

func earlier(a, b *time.Time) *time.Time {
	if a == nil || b != nil && b.Before(*a) {
		return b
	}
	return a
}

func parseMaxAge(raw string) (int64, bool) {
	age, err := strconv.ParseUint(raw, 10, 53)
	return int64(age), err == nil
}
