package oauth2

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// RegisteredClient holds the application model and its allowed grant types.
// A public client is identified by ID and never authenticated by a secret.
type RegisteredClient struct {
	// Owner is the optional resource owner for the client-credentials grant.
	Owner                                                     User
	Client                                                    Client
	Public                                                    bool
	RequireDPoP                                               bool
	GrantTypes                                                []GrantType
	RedirectURIs, PostLogoutRedirectURIs                      []string
	AccessTokenFormat, AccessTokenAlgorithm, IDTokenAlgorithm string
}

// ServerClients resolves registrations and verifies confidential client secrets.
// Applications can keep secret hashes or use a remote credential verifier.
type ServerClients interface {
	LookupClient(context.Context, string) (*RegisteredClient, error)
	VerifyClientSecret(context.Context, Client, string) (bool, error)
}

// lookupRegistration also validates registrations supplied directly in Go,
// where an adapter can construct a GrantType without calling ParseGrantType.
func lookupRegistration(ctx context.Context, clients ServerClients, id string) (*RegisteredClient, error) {
	reg, err := clients.LookupClient(ctx, id)
	if err != nil || reg == nil {
		return nil, err
	}
	for _, grant := range reg.GrantTypes {
		if _, err := ParseGrantType(string(grant)); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

// AuthenticatedClient is the registered client and the method it used to
// authenticate.
type AuthenticatedClient struct {
	Registration *RegisteredClient
	Method       ClientAuthMethod
}

func oauthFailure(code string) *Error { e, _ := NewError(ErrorOptions{Code: code}); return e }

// AuthenticateClient identifies the check that actually succeeded and rejects
// ambiguous credentials. form must contain body parameters only.
func AuthenticateClient(ctx context.Context, clients ServerClients, header http.Header, form url.Values) (*AuthenticatedClient, error) {
	if clients == nil {
		return nil, errors.New("missing client registry")
	}
	headers := header.Values("Authorization")
	if len(headers) > 1 {
		return nil, oauthFailure("invalid_request")
	}
	id := form.Get("client_id")
	secret := form.Get("client_secret")
	method := AuthNone
	for _, key := range []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"} {
		if len(form[key]) > 1 {
			return nil, oauthFailure("invalid_request")
		}
	}
	basic := false
	if len(headers) == 1 {
		scheme, _, _ := strings.Cut(strings.TrimSpace(headers[0]), " ")
		basic = strings.EqualFold(scheme, "Basic")
	}
	assertion := form.Has("client_assertion") || form.Has("client_assertion_type")
	if (basic && form.Has("client_secret")) || (assertion && (basic || form.Has("client_secret"))) {
		return nil, oauthFailure("invalid_request")
	}
	if assertion {
		return nil, oauthFailure("invalid_client")
	}
	if basic {
		name, pass, ok := ParseBasicAuth(headers[0])
		if !ok {
			return nil, oauthFailure("invalid_client")
		}
		if form.Has("client_id") && name != id {
			return nil, oauthFailure("invalid_request")
		}
		id, secret, method = name, pass, AuthClientSecretBasic
	} else if form.Has("client_secret") {
		method = AuthClientSecretPost
	}
	if id == "" {
		return nil, oauthFailure("invalid_client")
	}
	reg, err := lookupRegistration(ctx, clients, id)
	if err != nil {
		return nil, fixedServiceError(ctx, err, "invalid_client")
	}
	if reg == nil {
		return nil, oauthFailure("invalid_client")
	}
	if reg.Client == nil || reg.Client.ClientID() != id {
		return nil, errors.New("client service returned mismatched ID")
	}
	if reg.Public {
		if secret != "" {
			return nil, oauthFailure("invalid_client")
		}
		return &AuthenticatedClient{reg, AuthNone}, nil
	}
	if secret == "" || IsSecretPlaceholder(secret) {
		return nil, oauthFailure("invalid_client")
	}
	valid, err := clients.VerifyClientSecret(ctx, reg.Client, secret)
	if err != nil {
		return nil, fixedServiceError(ctx, err, "invalid_client")
	}
	if !valid {
		return nil, oauthFailure("invalid_client")
	}
	return &AuthenticatedClient{reg, method}, nil
}
