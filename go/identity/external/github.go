package external

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/udibo/oauth2/go"
	"net/http"
	"strconv"

	"github.com/udibo/oauth2/go/internal/jsonobject"
)

// GitHubOptions configures NewGitHubProvider.
type GitHubOptions struct {
	ClientID     string
	ClientSecret oauth2.Secret
	Scopes       []string
	Transport    http.RoundTripper
}

// NewGitHubProvider returns a GitHub OAuth provider. It asks for read:user and
// user:email when Scopes is nil.
func NewGitHubProvider(o GitHubOptions) (Provider, error) {
	scopes := o.Scopes
	if scopes == nil {
		scopes = []string{"read:user", "user:email"}
	}
	client := providerHTTP(o.Transport)
	return NewOAuth2Provider(OAuth2Options{ID: "github", DisplayName: "GitHub", ClientID: o.ClientID, ClientSecret: o.ClientSecret,
		DefaultScopes: scopes, Transport: o.Transport, UsesPKCE: true, Issuer: "https://github.com",
		AuthorizationEndpoint: "https://github.com/login/oauth/authorize", TokenEndpoint: "https://github.com/login/oauth/access_token", UserInfoEndpoint: "https://api.github.com/user",
		MapProfile: func(ctx context.Context, user map[string]json.RawMessage, token TokenResult) (*Profile, error) {
			return githubProfile(ctx, client, user, token.AccessToken.Expose())
		}})
}

func githubProfile(ctx context.Context, client *http.Client, user map[string]json.RawMessage, token string) (*Profile, error) {
	id := stringField(user, "id")
	if id == "" {
		id = string(user["id"])
	}
	number, err := strconv.ParseUint(id, 10, 64)
	if err != nil || number == 0 || strconv.FormatUint(number, 10) != id {
		return nil, &Error{"github", ProviderError, "GitHub profile has no valid user ID"}
	}
	p := &Profile{Subject: id, Email: stringField(user, "email"), Name: stringField(user, "name"), Picture: stringField(user, "avatar_url"), Raw: user}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user/emails", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	data, status, err := readProviderResponse(ctx, client, "github", req)
	if err != nil {
		if status >= 400 && status <= 599 {
			return p, nil
		}
		return nil, err
	}
	if !json.Valid(data) {
		return nil, &Error{"github", ProviderError, "invalid GitHub email list"}
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(data, &entries); err != nil || entries == nil {
		return p, nil
	}
	p.Raw["emails"] = data
	best := 0
	for _, raw := range entries {
		fields, err := jsonobject.Decode(raw)
		if err != nil || stringField(fields, "email") == "" {
			continue
		}
		verified := bytes.Equal(fields["verified"], []byte("true"))
		priority := 1
		if verified {
			priority = 2
		}
		if bytes.Equal(fields["primary"], []byte("true")) {
			priority = 3
		}
		if priority > best {
			p.Email = stringField(fields, "email")
			p.EmailVerified = verified
			best = priority
		}
	}
	return p, nil
}
