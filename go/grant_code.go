package oauth2

import (
	"context"

	"errors"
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

type AuthorizationCodeGrant struct {
	// IssueCode defaults to NewAuthorizationCodeIssuer with the server clock.
	IssueCode AuthorizationCodeIssuer
	OnReuse   func(context.Context, CodeReuseEvent)
	// ExtraChallengeMethods extends the default S256-only PKCE configuration.
	ExtraChallengeMethods ChallengeMethods
	// Approve authenticates the resource owner and obtains their consent using
	// the application's session. It must respect the requested prompt modes.
	Approve func(context.Context, *http.Request, AuthorizationPrompt) (AuthorizationApproval, error)
}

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

func approvedScope(ctx context.Context, p TokenPolicy, sub GrantSubject) (Scope, error) {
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
	granted, err := approvedScope(ctx, policy, subject)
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
	return url.ParseQuery(raw)
}

func (s *AuthorizationServer) authorize(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	q, err := authorizationParameters(w, r)
	if err != nil || len(q["client_id"]) != 1 || len(q["redirect_uri"]) != 1 {
		_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
		return
	}
	reg, err := lookupRegistration(r.Context(), s.options.Services.Clients, q.Get("client_id"))
	if err != nil {
		_ = ProtocolError(err).Write(w, s.options.ErrorFormat)
		return
	}
	redirect := q.Get("redirect_uri")
	if reg == nil || reg.Client == nil || reg.Client.ClientID() != q.Get("client_id") || safeEndpoint(redirect, s.options.AllowLoopbackHTTP) != nil {
		_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
		return
	}
	if _, ok := MatchRedirectURI(reg.RedirectURIs, redirect, s.options.IsPublicSuffix); !ok {
		_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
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
		if len(v) != 1 && name != "resource" {
			_ = oauthFailure("invalid_request").Write(w, s.options.ErrorFormat)
			return
		}
	}
	code, err := s.issueCode(r, reg, q)
	if err != nil {
		fixed.Set("error", ProtocolError(err).Code())
	} else {
		fixed.Set("code", code)
	}
	if q.Has("state") {
		fixed.Set("state", q.Get("state"))
	}
	fixed.Set("iss", s.options.Issuer)
	location.RawQuery = fixed.Encode()
	w.Header().Set("Location", location.String())
	w.WriteHeader(http.StatusFound)
}

func (s *AuthorizationServer) issueCode(r *http.Request, reg *RegisteredClient, q url.Values) (string, error) {
	if !slices.Contains(reg.GrantTypes, "authorization_code") {
		return "", oauthFailure("unauthorized_client")
	}
	if q.Get("response_type") != "code" {
		return "", oauthFailure("unsupported_response_type")
	}
	if q.Has("request") {
		return "", oauthFailure("request_not_supported")
	}
	if q.Has("request_uri") {
		return "", oauthFailure("request_uri_not_supported")
	}
	for _, name := range []string{"dpop_jkt", "claims", "authorization_details", "id_token_hint"} {
		if q.Has(name) {
			return "", oauthFailure("invalid_request")
		}
	}
	if q.Has("response_mode") && q.Get("response_mode") != "query" {
		return "", oauthFailure("invalid_request")
	}
	challenge := q.Get("code_challenge")
	method := q.Get("code_challenge_method")
	if !q.Has("code_challenge_method") {
		method = "S256"
	}
	if method == "" || s.options.AuthorizationCode.ExtraChallengeMethods.Lookup(method) == nil || !ValidCodeChallenge(challenge, method) {
		return "", oauthFailure("invalid_request")
	}
	scope, err := scopeParameter(q)
	if err != nil {
		return "", err
	}
	if s.scopes.Present() && !s.scopes.Contains(scope) {
		return "", oauthFailure("invalid_scope")
	}
	prompt := authenticationValues(q.Get("prompt"))
	if !validSubset(prompt, []string{"none", "login", "consent"}) || slices.Contains(prompt, "none") && len(prompt) != 1 {
		return "", oauthFailure("invalid_request")
	}
	requestedResource, err := ResourceIndicator(q)
	if err != nil {
		return "", err
	}
	authPrompt := AuthorizationPrompt{RedirectURI: q.Get("redirect_uri"), Resource: requestedResource, Client: reg.Client, Scope: scope, Prompt: prompt, ACRValues: authenticationValues(q.Get("acr_values"))}
	if raw := q.Get("max_age"); raw != "" {
		age, err := strconv.ParseUint(raw, 10, 53)
		if err != nil {
			return "", oauthFailure("invalid_request")
		}
		authPrompt.MaxAgeSeconds = new(int64(age))
	}
	if scope.Has("openid") && (s.options.SigningKeys == nil || reg.IDTokenAlgorithm != "" && !slices.Contains(s.options.SigningKeys.algorithms, reg.IDTokenAlgorithm)) {
		return "", oauthFailure("invalid_scope")
	}
	callbackPrompt := authPrompt
	callbackPrompt.Prompt = slices.Clone(authPrompt.Prompt)
	callbackPrompt.MaxAgeSeconds = copyPtr(authPrompt.MaxAgeSeconds)
	approval, err := s.options.AuthorizationCode.Approve(r.Context(), r, callbackPrompt)
	if err != nil {
		return "", err
	}
	if approval.User == nil {
		return "", oauthFailure("access_denied")
	}
	if !SatisfiesAuthenticationRequest(authPrompt, approval, s.options.Services.Clock()) {
		return "", oauthFailure("login_required")
	}

	sub := GrantSubject{Client: reg.Client, User: approval.User, Scope: approval.Scope}
	if _, err = sub.Subject(); err != nil {
		return "", err
	}
	other, err := lookupRegistration(r.Context(), s.options.Services.Clients, approval.User.UserID())
	if err != nil {
		return "", err
	}
	if other != nil {
		return "", errors.New("user ID collides with a registered client")
	}
	if !scope.Contains(sub.Scope) {
		return "", errors.New("approval expanded scope")
	}
	sub.Scope, err = approvedBoundScope(r.Context(), s.options.Services.Policy, sub)
	if err != nil {
		return "", err
	}
	resource, err := acceptedResource(r.Context(), s.options.Services.ResourcePolicy, sub, "authorization_code", q)
	if err != nil {
		return "", err
	}
	if method == "S256" && len(challenge) != 43 {
		return "", oauthFailure("invalid_request")
	}
	value, expiry, err := s.options.AuthorizationCode.IssueCode(r.Context(), sub)
	if err != nil {
		return "", err
	}
	if value == "" || StoredExpired(s.options.Services.Clock(), &expiry, 0) {
		return "", errors.New("authorization code issuer returned an empty or expired code")
	}
	code := AuthorizationCode{Resource: resource, GrantSubject: sub, Code: value, RedirectURI: q.Get("redirect_uri"), Challenge: challenge, ChallengeMethod: method, Nonce: q.Get("nonce"), Authentication: copyAuth(approval.Authentication), ExpiresAt: expiry}
	if err = s.options.Services.AuthorizationCodes.SaveAuthorizationCode(r.Context(), code); err != nil {
		return "", err
	}
	if resource != "" {
		saved, err := s.options.Services.AuthorizationCodes.GetAuthorizationCode(r.Context(), code.Code)
		if err != nil {
			return "", err
		}
		if saved == nil || saved.Resource != resource {
			_, err = s.options.Services.AuthorizationCodes.ConsumeAuthorizationCode(r.Context(), code.Code)
			return "", errors.Join(errors.New("authorization store lost the requested resource"), err)
		}
	}
	return code.Code, nil
}

func (g AuthorizationCodeGrant) Exchange(ctx context.Context, s ServerServices, c *AuthenticatedClient, r GrantRequest) (*Token, error) {
	store := s.AuthorizationCodes
	value := r.Form.Get("code")
	if value == "" {
		return nil, oauthFailure("invalid_request")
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
	if !ValidVerifier(verifier) {
		return refused(oauthFailure("invalid_request"))
	}
	if code.User == nil || code.Client == nil || code.Client.ClientID() != c.Registration.Client.ClientID() || !g.ExtraChallengeMethods.verify(verifier, code.Challenge, code.ChallengeMethod) || code.RedirectURI == "" || code.RedirectURI != r.Form.Get("redirect_uri") {
		return refused(oauthFailure("invalid_grant"))
	}
	if err := checkBoundResource(s.ResourcePolicy, r.Form, code.Resource); err != nil {
		return refused(err)
	}
	t, err := mintUserToken(ctx, s, AccessTokenRequest{GrantSubject: code.GrantSubject, Resource: code.Resource, Authentication: copyAuth(code.Authentication), Confirmation: r.Confirmation}, nil, s.RefreshTokens != nil && slices.Contains(c.Registration.GrantTypes, "refresh_token"))
	if err != nil {
		var overBudget *TokenSizeError
		if errors.As(err, &overBudget) {
			return nil, err
		}
		return refused(err)
	}
	t.Code = value
	t.CodeVerifierHash = digest(verifier)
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
		if saved.User == nil || saved.Client == nil || saved.User.UserID() != code.User.UserID() || saved.Client.ClientID() != c.Registration.Client.ClientID() || !code.Scope.Contains(saved.Scope) || saved.Resource != code.Resource || r.Confirmation != nil && (saved.Confirmation == nil || *saved.Confirmation != *r.Confirmation) {
			id := c.Registration.Client.ClientID()
			_, err := store.RevokeCode(ctx, value, &id, nil)
			return nil, errors.Join(errors.New("exchange did not preserve the approved grant"), err)
		}
		if err := checkStoredResource(ctx, store, saved, code.Resource); err != nil {
			return nil, err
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

func mintUserToken(ctx context.Context, s ServerServices, req AccessTokenRequest, prior *RefreshCredential, refresh bool) (*Token, error) {
	if _, err := req.Subject(); err != nil {
		return nil, err
	}
	expiry, err := s.Policy.AccessTokenExpiresAt(ctx, req.GrantSubject)
	if err != nil {
		return nil, err
	}
	req.ExpiresAt = expiry
	t := &Token{AccessTokenRequest: req}
	if refresh {
		anchor := s.Clock()
		family := ""
		if prior != nil {
			if prior.FamilyCreatedAt == nil || prior.FamilyID == "" {
				return nil, errors.New("missing refresh family anchor")
			}
			anchor = *prior.FamilyCreatedAt
			family = prior.FamilyID
		} else {
			family = randomCredential()
		}
		ceiling, err := s.Policy.RefreshTokenFamilyExpiresAt(ctx, req.GrantSubject, anchor)
		if err != nil {
			return nil, err
		}
		if StoredExpired(s.Clock(), ceiling, 0) {
			return nil, oauthFailure("invalid_grant")
		}
		expiry, err := s.Policy.RefreshTokenExpiresAt(ctx, req.GrantSubject)
		if err != nil {
			return nil, err
		}
		val, err := s.Generator.GenerateRefreshToken(ctx, req.GrantSubject)
		if err != nil {
			return nil, err
		}
		if val == "" {
			return nil, errors.New("empty refresh credential")
		}
		t.Refresh = &RefreshCredential{Value: val, FamilyID: family, FamilyCreatedAt: &anchor, ExpiresAt: earlier(expiry, ceiling)}
		t.ExpiresAt = earlier(t.ExpiresAt, ceiling)
	}
	t.AccessToken, err = s.Generator.GenerateAccessToken(ctx, t.AccessTokenRequest)
	if err != nil {
		return nil, err
	}
	if t.AccessToken == "" {
		return nil, errors.New("empty access credential")
	}
	return t, nil
}
