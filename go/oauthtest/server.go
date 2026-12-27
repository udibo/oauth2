package oauthtest

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity"
)

// ServerOptions configures an in-process issuer. The fixture uses HTTPS URLs
// and performs no network I/O. Nil Grants selects code, refresh, device and
// client credentials. The password grant must be requested explicitly.
type ServerOptions struct {
	Issuer      string
	Clock       oauth2.Clock
	Users       []UserFixture
	Clients     []ClientFixture
	Grants      []oauth2.GrantType
	Hasher      identity.PBKDF2PasswordHasher
	Scopes      []string
	SigningKeys *oauth2.SigningKeys
	Policy      oauth2.TokenPolicy
	Generator   oauth2.TokenGenerator
	Approve     func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error)
}

// Server is an in-memory authorization server for tests, with its directory,
// token store and an HTTP client that reaches it without a network.
type Server struct {
	*oauth2.AuthorizationServer
	Directory *Directory
	Tokens    *oauth2.MemoryTokenStore
	// HTTPClient is bound to this fixture's origin.
	HTTPClient *http.Client
	issuer     *url.URL
}
type approvalUser struct{}

// NewServer starts a test server. The issuer defaults to
// https://issuer.example.
func NewServer(ctx context.Context, o ServerOptions) (*Server, error) {
	if o.Issuer == "" {
		o.Issuer = "https://issuer.example"
	}
	issuer, err := url.Parse(o.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.Path != "" && issuer.Path != "/" {
		return nil, errors.New("test server requires an HTTPS origin")
	}
	o.Issuer = strings.TrimSuffix(o.Issuer, "/")
	d, err := NewDirectory(ctx, o.Users, o.Clients, o.Hasher)
	if err != nil {
		return nil, err
	}
	store, err := oauth2.NewMemoryTokenStore(o.Clock, d.ModelLookup())
	if err != nil {
		return nil, err
	}
	server := oauth2.AuthorizationServerOptions{Issuer: o.Issuer, SigningKeys: o.SigningKeys, Scopes: o.Scopes, IsPublicSuffix: oauth2.IsPublicSuffix, Services: oauth2.ServerServices{Clients: d, Tokens: store, AuthorizationCodes: store, DeviceCodes: store, RefreshTokens: store, Clock: o.Clock, Policy: o.Policy, Generator: o.Generator}}
	approve := o.Approve
	if approve == nil {
		approve = func(ctx context.Context, _ *http.Request, p oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
			u, _ := ctx.Value(approvalUser{}).(oauth2.User)
			if u == nil {
				d.mu.RLock()
				u = d.firstUser
				d.mu.RUnlock()
			}
			if u == nil {
				return oauth2.AuthorizationApproval{}, errors.New("test authorization requires a seeded user")
			}
			return oauth2.AuthorizationApproval{User: u, Scope: p.Scope}, nil
		}
	}
	grants := o.Grants
	if grants == nil {
		grants = []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType, oauth2.DeviceCodeGrantType}
	}
	for i, g := range grants {
		if slices.Contains(grants[:i], g) {
			return nil, errors.New("duplicate fixture grant")
		}
		switch g {
		case oauth2.AuthorizationCodeGrantType:
			server.AuthorizationCode = &oauth2.AuthorizationCodeGrant{Approve: approve}
		case oauth2.RefreshTokenGrantType:
			server.RefreshToken = &oauth2.RefreshTokenGrant{}
		case oauth2.ClientCredentialsGrantType:
			server.ClientCredentials = &oauth2.ClientCredentialsGrant{}
		case oauth2.DeviceCodeGrantType:
			server.DeviceCode = &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: o.Issuer + "/device"}
		case oauth2.PasswordGrantType:
			server.Password = &oauth2.PasswordGrant{Authenticate: func(ctx context.Context, _ oauth2.Client, name, password string) (oauth2.User, error) {
				return d.AuthenticateUser(ctx, name, password)
			}}
		default:
			return nil, errors.New("unsupported fixture grant")
		}
	}
	handler, err := oauth2.NewAuthorizationServer(server)
	if err != nil {
		return nil, err
	}
	s := &Server{AuthorizationServer: handler, Directory: d, Tokens: store, issuer: issuer}
	s.HTTPClient = &http.Client{Transport: localTransport{s}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s, nil
}

type localTransport struct{ s *Server }

func (t localTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	if r.URL.Path == "/authorize" || r.URL.Path == "/end_session" {
		return nil, errors.New("use the interactive handler for browser requests")
	}
	return t.s.dispatch(r)
}
func (s *Server) dispatch(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	if r.URL.User != nil || r.URL.Scheme != s.issuer.Scheme || !strings.EqualFold(r.URL.Host, s.issuer.Host) {
		return nil, errors.New("request outside test issuer origin")
	}
	serverReq := r.Clone(r.Context())
	serverReq.RequestURI = r.URL.RequestURI()
	serverReq.Host = r.URL.Host
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, serverReq)
	res := rec.Result()
	res.Request = r
	return res, nil
}

// Authorize uses a selected user, or the first seed when user is nil.
// Applications can override the entire approval step in ServerOptions.
func (s *Server) Authorize(ctx context.Context, target string, user oauth2.User) (*http.Response, error) {
	if user != nil {
		ctx = context.WithValue(ctx, approvalUser{}, user)
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if r.URL.Path != "/authorize" {
		return nil, errors.New("expected an authorization request")
	}
	return s.dispatch(r)
}
