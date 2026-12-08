// Command api-service is a standalone API whose routes are gated by access
// tokens an external authorization server issues. Tokens are checked by
// introspection (RFC 7662), and each route shows a different scope
// requirement:
//
//   - GET /api/public: no token required.
//   - GET /api/private: any valid token.
//   - GET /api/write: the token must carry write.
//   - GET /api/admin: the token must carry admin.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/udibo/oauth2/go"
)

// client is the client a token was issued to, as the authorization server names it.
type client string

func (c client) ClientID() string { return string(c) }

// user is the user a token was issued for.
type user string

func (u user) UserID() string { return string(u) }

// config is read from the environment; every variable is optional.
type config struct {
	Addr, AuthServerURL, ClientID string
	ClientSecret                  oauth2.Secret
	Origin                        string
}

func configFromEnv(lookup func(string) (string, bool)) (config, error) {
	read := func(name, fallback string) string {
		if v, ok := lookup(name); ok {
			return v
		}
		return fallback
	}
	port, err := strconv.ParseUint(read("PORT", "8002"), 10, 16)
	if err != nil {
		return config{}, fmt.Errorf("PORT must be a port number: %w", err)
	}
	host := read("HOST", "127.0.0.1")
	if net.ParseIP(host) == nil {
		return config{}, errors.New("HOST must be an IP address")
	}
	issuer := read("AUTH_SERVER_URL", "http://127.0.0.1:9000")
	if u, err := url.Parse(issuer); err != nil || u.Host == "" {
		return config{}, errors.New("AUTH_SERVER_URL must be an absolute URL")
	}
	secret, err := oauth2.NewSecret(read("CLIENT_SECRET", "api-service-secret"))
	if err != nil || secret.IsEmpty() {
		return config{}, errors.New("CLIENT_SECRET must be a non-empty secret")
	}
	addr := net.JoinHostPort(host, strconv.FormatUint(port, 10))
	return config{Addr: addr, AuthServerURL: issuer, ClientID: read("CLIENT_ID", "api-service"), ClientSecret: secret, Origin: "http://" + addr}, nil
}

// newTokenReader introspects each token at the authorization server, as the
// confidential client this service is registered as.
func newTokenReader(c config, httpClient *http.Client) (oauth2.TokenReader, error) {
	introspector, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: c.AuthServerURL, ClientID: c.ClientID, ClientSecret: c.ClientSecret,
		HTTPClient: httpClient, Clock: time.Now, AllowLoopbackHTTP: true,
	})
	if err != nil {
		return nil, err
	}
	return &oauth2.IntrospectionTokenReader{Client: introspector, Lookup: oauth2.ModelLookup{
		Client: func(_ context.Context, id string) (oauth2.Client, error) { return client(id), nil },
		User:   func(_ context.Context, id string) (oauth2.User, error) { return user(id), nil },
	}}, nil
}

// routes mounts the four API routes over tokens.
func routes(origin string, tokens oauth2.TokenReader) (http.Handler, error) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/public", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, map[string]any{"message": "anyone can read this"})
	})
	for path, scope := range map[string]string{"/api/private": "", "/api/write": "write", "/api/admin": "admin"} {
		var required oauth2.Scope
		if scope != "" {
			var err error
			if required, err = oauth2.NewScope(scope); err != nil {
				return nil, err
			}
		}
		protected, err := oauth2.NewResourceHandler(oauth2.ResourceServerOptions{
			Services: &oauth2.ResourceContext{Origin: origin, Tokens: tokens},
			Clock:    time.Now,
			Scope:    oauth2.ScopeRequirement{Required: required},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth2.RequestToken(r.Context())
			body := map[string]any{"client": token.Client.ClientID(), "scope": token.Scope.String()}
			if token.User != nil {
				body["user"] = token.User.UserID()
			}
			reply(w, body)
		}))
		if err != nil {
			return nil, err
		}
		mux.Handle("GET "+path, protected)
	}
	return mux, nil
}

func reply(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

func main() {
	c, err := configFromEnv(os.LookupEnv)
	if err != nil {
		log.Fatal(err)
	}
	tokens, err := newTokenReader(c, &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		log.Fatal(err)
	}
	handler, err := routes(c.Origin, tokens)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("Listening on %s", c.Origin)
	server := &http.Server{Addr: c.Addr, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}
