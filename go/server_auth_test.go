package oauth2_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"github.com/udibo/oauth2/go"
)

type authRegistry struct{ checks int }

func (r *authRegistry) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	switch id {
	case "web", "spa":
		return &oauth2.RegisteredClient{Client: registeredClient(id), Public: id == "spa"}, nil
	}
	return nil, nil
}
func (r *authRegistry) VerifyClientSecret(_ context.Context, c oauth2.Client, secret string) (bool, error) {
	r.checks++
	return c.ClientID() == "web" && secret == "secret", nil
}
func TestActualClientAuthentication(t *testing.T) {
	for _, tc := range []struct {
		name, id, secret string
		basic            bool
		want             oauth2.ClientAuthMethod
		checks           int
		refused          bool
	}{
		{"confidential basic", "web", "secret", true, oauth2.AuthClientSecretBasic, 1, false}, {"confidential post", "web", "secret", false, oauth2.AuthClientSecretPost, 1, false},
		{"public ID only", "spa", "", false, oauth2.AuthNone, 0, false}, {"public empty basic", "spa", "", true, oauth2.AuthNone, 0, false},
		{"public with presented secret", "spa", "unused", true, oauth2.AuthNone, 0, false}, {"unknown ID", "missing", "secret", true, "", 0, true},
		{"confidential empty", "web", "", true, "", 0, true}, {"wrong secret", "web", "wrong", true, "", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registry := &authRegistry{}
			h := http.Header{}
			f := url.Values{}
			if tc.basic {
				h.Set("Authorization", oauth2.BasicAuth(tc.id, tc.secret))
			} else {
				f.Set("client_id", tc.id)
				if tc.secret != "" {
					f.Set("client_secret", tc.secret)
				}
			}
			auth, err := oauth2.AuthenticateClient(t.Context(), registry, h, f)
			if tc.refused {
				var e *oauth2.Error
				if !errors.As(err, &e) || e.Code() != "invalid_client" || auth != nil {
					t.Fatalf("unexpected refusal: %v", err)
				}
			} else if err != nil || auth.Method != tc.want || auth.Registration.Client.ClientID() != tc.id {
				t.Fatalf("wrong authentication method: %v", err)
			}
			if registry.checks != tc.checks {
				t.Fatalf("secret checks %d, want %d", registry.checks, tc.checks)
			}
		})
	}
}
