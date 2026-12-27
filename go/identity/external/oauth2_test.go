package external

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/udibo/oauth2/go"
)

func TestOAuth2ProviderExchange(t *testing.T) {
	mux := http.NewServeMux()
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	var exchanges, profiles, redirects atomic.Int32
	var answer atomic.Value
	answer.Store(`{"access_token":"abc"}`)
	verifier := oauth2.NewVerifier()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		if r.Method != "POST" || r.PostFormValue("client_secret") != "secret" || r.PostFormValue("code_verifier") != verifier || r.PostFormValue("redirect_uri") != "https://app.example/cb" {
			t.Error("incorrect token exchange")
		}
		if answer.Load().(string) == "redirect" {
			http.Redirect(w, r, "/redirect", http.StatusTemporaryRedirect)
			return
		}
		_, _ = w.Write([]byte(answer.Load().(string)))
	})
	mux.HandleFunc("/user", func(w http.ResponseWriter, r *http.Request) {
		profiles.Add(1)
		if r.Header.Get("Authorization") != "Bearer abc" {
			t.Error("wrong userinfo credential")
		}
		_, _ = w.Write([]byte(`{"id":"310","email":"a@example.com","verified":true,"username":"abc","avatar":"a_b"}`))
	})
	mux.HandleFunc("/redirect", func(http.ResponseWriter, *http.Request) { redirects.Add(1) })
	o := OAuth2Options{ID: "example", ClientID: "client", ClientSecret: oauth2.MustSecret("secret"), UsesPKCE: true, Issuer: server.URL, RequireIssuer: true, AuthorizationEndpoint: server.URL + "/authorize?tenant=one",
		TokenEndpoint: server.URL + "/token", UserInfoEndpoint: server.URL + "/user", Transport: server.Client().Transport, MapProfile: discordProfile}
	p, err := NewOAuth2Provider(o)
	if err != nil {
		t.Fatal(err)
	}
	in := ProfileInput{Code: oauth2.MustSecret("code"), RedirectURI: "https://app.example/cb", CodeVerifier: oauth2.MustSecret(verifier)}
	target, err := p.AuthorizationURL(t.Context(), AuthorizationInput{RedirectURI: in.RedirectURI, State: "state", CodeChallenge: oauth2.S256Challenge(verifier), Scopes: []string{"identify", "email"}})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(target)
	q := u.Query()
	if q.Get("scope") != "identify email" || q.Get("tenant") != "one" || q.Get("state") != "state" || q.Get("code_challenge_method") != "S256" || strings.Contains(target, verifier) || strings.Contains(target, "secret") {
		t.Fatal("bad authorization URL")
	}
	wrong := "https://other.example"
	for _, iss := range []*string{nil, &wrong} {
		in.Issuer = iss
		_, err := p.FetchProfile(t.Context(), in)
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != InvalidCallback || exchanges.Load() != 0 {
			t.Fatal("issuer checked after exchange", err)
		}
	}
	in.Issuer = &server.URL
	profile, err := p.FetchProfile(t.Context(), in)
	if err != nil || profile.Subject != "310" || profile.Provider != "example" || !profile.EmailVerified || profile.Name != "abc" || profile.Picture != "https://cdn.discordapp.com/avatars/310/a_b.gif" || profile.Raw["access_token"] != nil {
		t.Fatal(profile, err)
	}
	for _, response := range []string{`{"error":"bad","access_token":"abc"}`, `{"access_token":"abc","access_token":"other"}`, strings.Repeat("a", 65537), "redirect"} {
		answer.Store(response)
		if _, err := p.FetchProfile(t.Context(), in); err == nil || strings.Contains(err.Error(), "secret") {
			t.Fatal("accepted a failed or ambiguous exchange", err)
		}
	}
	if profiles.Load() != 1 || redirects.Load() != 0 {
		t.Fatal("unexpected credential forwarding")
	}
	o.UserInfoEndpoint = ""
	o.MapProfile = func(_ context.Context, raw map[string]json.RawMessage, token TokenResult) (*Profile, error) {
		return &Profile{Subject: stringField(raw, "sub")}, nil
	}
	onlyToken, err := NewOAuth2Provider(o)
	if err != nil {
		t.Fatal(err)
	}
	answer.Store(`{"sub":"10","access_token":"abc","refresh_token":"private"}`)
	profile, err = onlyToken.FetchProfile(t.Context(), in)
	if err != nil || profile.Subject != "10" || profile.Raw != nil {
		t.Fatal("token endpoint credentials retained in profile", err)
	}
	d, err := NewDiscordProvider(DiscordOptions{ClientID: "app", ClientSecret: oauth2.MustSecret("secret")})
	if err != nil || d.Info().ID != "discord" || len(d.Info().DefaultScopes) != 2 {
		t.Fatal("Discord defaults", err)
	}
}

func TestOAuth2ProviderLoopbackEndpoints(t *testing.T) {
	o := OAuth2Options{ID: "example", ClientID: "client", ClientSecret: oauth2.MustSecret("secret"), MapProfile: discordProfile,
		AuthorizationEndpoint: "http://localhost:8080/authorize", TokenEndpoint: "http://127.0.0.1:8080/token", UserInfoEndpoint: "http://[::1]:8080/user", Issuer: "http://LOCALHOST:8080"}
	if _, err := NewOAuth2Provider(o); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"http://localhost.idp.example/token", "http://127.1/token", "https://u:p@idp.example/token"} {
		o.TokenEndpoint = token
		var e *Error
		if _, err := NewOAuth2Provider(o); !errors.As(err, &e) || e.Code != Configuration {
			t.Errorf("accepted %q", token)
		}
	}
}

func TestDiscordPictureNeedsAnImageHash(t *testing.T) {
	for avatar, want := range map[string]string{
		"8342729096ea3675442027381ff50dfe":   "https://cdn.discordapp.com/avatars/80351110224678912/8342729096ea3675442027381ff50dfe.png",
		"a_1269e74af4df7417b13759eae50c83dc": "https://cdn.discordapp.com/avatars/80351110224678912/a_1269e74af4df7417b13759eae50c83dc.gif",
		"../../evil":                         "", "A1B2": "", "a_": "", "abc?x=1": "",
	} {
		fields := map[string]json.RawMessage{"id": json.RawMessage(`"80351110224678912"`), "avatar": json.RawMessage(strconv.Quote(avatar))}
		p, err := discordProfile(t.Context(), fields, TokenResult{})
		if err != nil || p.Picture != want {
			t.Errorf("avatar %q: picture %q", avatar, p.Picture)
		}
	}
}
