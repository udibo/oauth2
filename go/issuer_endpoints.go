package oauth2

import (
	"errors"
	"net/url"
	"path"
	"strings"
)

// ServerEndpoint names an issuer route. Its value is the default handler path.
type ServerEndpoint string

const (
	EndpointAuthorization       ServerEndpoint = "/authorize"
	EndpointToken               ServerEndpoint = "/token"
	EndpointRevocation          ServerEndpoint = "/revoke"
	EndpointIntrospection       ServerEndpoint = "/introspect"
	EndpointDeviceAuthorization ServerEndpoint = "/device_authorization"
	EndpointJWKS                ServerEndpoint = "/jwks"
	EndpointUserInfo            ServerEndpoint = "/userinfo"
	EndpointEndSession          ServerEndpoint = "/end_session"
	EndpointMetadata            ServerEndpoint = "/.well-known/oauth-authorization-server"
	EndpointOIDCMetadata        ServerEndpoint = "/.well-known/openid-configuration"
)

func ServerEndpoints() []ServerEndpoint {
	return []ServerEndpoint{EndpointAuthorization, EndpointToken, EndpointRevocation, EndpointIntrospection, EndpointDeviceAuthorization, EndpointJWKS, EndpointUserInfo, EndpointEndSession, EndpointMetadata, EndpointOIDCMetadata}
}
func (e ServerEndpoint) Methods() []string {
	switch e {
	case EndpointAuthorization, EndpointEndSession, EndpointUserInfo:
		return []string{"GET", "POST"}
	case EndpointToken, EndpointRevocation, EndpointIntrospection, EndpointDeviceAuthorization:
		return []string{"POST"}
	case EndpointJWKS, EndpointMetadata, EndpointOIDCMetadata:
		return []string{"GET"}
	default:
		return nil
	}
}

type issuerRoutes struct {
	byPath map[string]ServerEndpoint
	public map[ServerEndpoint]string
}

func resolveIssuerRoutes(issuer string, config map[ServerEndpoint]string, loopback bool) (issuerRoutes, error) {
	r := issuerRoutes{map[string]ServerEndpoint{}, map[ServerEndpoint]string{}}
	for e := range config {
		if e.Methods() == nil {
			return r, errors.New("unknown issuer endpoint")
		}
	}
	for _, e := range ServerEndpoints() {
		route := string(e)
		public := ""
		if v, ok := config[e]; ok {
			if v == "" {
				return r, errors.New("empty issuer endpoint")
			}
			if strings.HasPrefix(v, "/") {
				route = v
			} else {
				if err := safeEndpoint(v, loopback); err != nil {
					return r, err
				}
				u, _ := url.Parse(v)
				if u.RawQuery != "" || u.ForceQuery {
					return r, errors.New("issuer endpoint must not contain query parameters")
				}
				route = u.EscapedPath()
				public = v
			}
		}
		if !strings.HasPrefix(route, "/") || strings.ContainsAny(route, "\\%?#") || strings.Contains(route, "//") || path.Clean(route) != route || strings.IndexFunc(route, func(r rune) bool { return r <= 32 || r >= 127 }) >= 0 || r.byPath[route] != "" {
			return r, errors.New("issuer endpoints require distinct canonical paths")
		}
		if public == "" {
			public = strings.TrimSuffix(issuer, "/") + route
		}
		r.byPath[route] = e
		r.public[e] = public
	}
	return r, nil
}

// EndpointURL returns the configured public URL for a known endpoint.
// Discovery advertises only endpoints enabled by the server's services.
func (s *AuthorizationServer) EndpointURL(e ServerEndpoint) string { return s.routes.public[e] }

func BuiltInGrantTypes() []GrantType {
	return []GrantType{AuthorizationCodeGrantType, DeviceCodeGrantType, RefreshTokenGrantType, ClientCredentialsGrantType, PasswordGrantType, TokenExchangeGrantType}
}
