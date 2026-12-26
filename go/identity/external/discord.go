package external

import (
	"context"
	"encoding/json"
	"github.com/udibo/oauth2/go"
	"net/http"
	"regexp"
	"strings"
)

// DiscordOptions configures NewDiscordProvider.
type DiscordOptions struct {
	ClientID     string
	ClientSecret oauth2.Secret
	Scopes       []string
	Transport    http.RoundTripper
}

// NewDiscordProvider returns a Discord OAuth 2.0 provider. It asks for identify
// and email when Scopes is nil.
func NewDiscordProvider(o DiscordOptions) (Provider, error) {
	scopes := o.Scopes
	if scopes == nil {
		scopes = []string{"identify", "email"}
	}
	return NewOAuth2Provider(OAuth2Options{ID: "discord", DisplayName: "Discord", ClientID: o.ClientID, ClientSecret: o.ClientSecret,
		DefaultScopes: scopes, Transport: o.Transport, Issuer: "https://discord.com", RequireIssuer: true, UsesPKCE: true,
		AuthorizationEndpoint: "https://discord.com/api/oauth2/authorize",
		TokenEndpoint:         "https://discord.com/api/oauth2/token", UserInfoEndpoint: "https://discord.com/api/users/@me", MapProfile: discordProfile})
}

var (
	discordAvatar = regexp.MustCompile(`^(a_)?[0-9a-f]{1,64}$`)
	discordID     = regexp.MustCompile(`^[0-9]+$`)
)

func discordProfile(_ context.Context, fields map[string]json.RawMessage, _ TokenResult) (*Profile, error) {
	p := &Profile{Subject: stringField(fields, "id"), Email: stringField(fields, "email"), Name: stringField(fields, "global_name")}
	if p.Name == "" {
		p.Name = stringField(fields, "username")
	}
	_ = json.Unmarshal(fields["verified"], &p.EmailVerified)
	if avatar := stringField(fields, "avatar"); discordAvatar.MatchString(avatar) && discordID.MatchString(p.Subject) {
		extension := ".png"
		if strings.HasPrefix(avatar, "a_") {
			extension = ".gif"
		}
		p.Picture = "https://cdn.discordapp.com/avatars/" + p.Subject + "/" + avatar + extension
	}
	return p, nil
}
