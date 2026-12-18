package bff_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/oauthtest"
)

// ExampleHandler_Protect signs a browser in at a separate HTTPS issuer, then
// uses its session cookie to call two routes with different scope requirements.
func ExampleHandler_Protect() {
	const origin = "https://app.example"
	clock := func() time.Time { return time.Unix(1800000000, 0) }
	issuer := exampleIssuer(origin, clock)
	defer issuer.Close()

	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		Issuer: issuer.URL, ClientID: "reports", ClientSecret: oauth2.MustSecret("example-secret"),
		Clock: clock, HTTPClient: issuer.Client(),
	})
	if err != nil {
		panic(err)
	}
	read, err := oauth2.NewScope("reports.read")
	if err != nil {
		panic(err)
	}
	sessions, err := bff.NewMemorySessionStore(clock, time.Hour)
	if err != nil {
		panic(err)
	}
	browser, err := bff.New(bff.Options{
		Client: client, Origin: origin, Clock: clock, Sessions: sessions, Scope: read,
	})
	if err != nil {
		panic(err)
	}

	// Map verified identities into application models. This app recognizes one
	// registered client and uses the issuer's subject as its user ID.
	reader := &oauth2.IntrospectionTokenReader{
		Client: client,
		Lookup: oauth2.ModelLookup{
			Client: func(_ context.Context, id string) (oauth2.Client, error) {
				if id == client.ClientID() {
					return client, nil
				}
				return nil, nil
			},
			User: func(_ context.Context, id string) (oauth2.User, error) {
				return reportUser(id), nil
			},
		},
	}
	mux := http.NewServeMux()
	mux.Handle("/auth/", browser)
	for _, route := range []struct{ path, permission string }{
		{"/api/reports", "reports.read"}, {"/api/admin", "reports.admin"},
	} {
		required, err := oauth2.NewScope(route.permission)
		if err != nil {
			panic(err)
		}
		protected, err := browser.Protect(oauth2.ResourceServerOptions{
			Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader},
			Clock:    clock, Scope: oauth2.ScopeRequirement{Required: required},
		}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, _ := oauth2.RequestToken(r.Context())
			if token.User == nil {
				http.Error(w, "user required", http.StatusForbidden)
				return
			}
			fmt.Fprintln(w, token.User.UserID())
		}))
		if err != nil {
			panic(err)
		}
		mux.Handle("GET "+route.path, protected)
	}

	exerciseBrowser(mux, origin, issuer)
	// Output:
	// Signed in: false user is null: true
	// Before sign-in: 401
	// Signed in: true user is null: true
	// Session without CSRF header: 403
	// 200 alex
	// Admin: 403
	// Missing CSRF header: 403
}

type reportClient string

func (id reportClient) ClientID() string { return string(id) }

type reportUser string

func (id reportUser) UserID() string { return string(id) }

func exampleIssuer(origin string, clock oauth2.Clock) *httptest.Server {
	server := httptest.NewUnstartedServer(nil)
	issuer, err := oauthtest.NewServer(context.Background(), oauthtest.ServerOptions{
		Issuer: "https://" + server.Listener.Addr().String(), Clock: clock,
		Scopes: []string{"reports.read", "reports.admin"},
		Users:  []oauthtest.UserFixture{{User: reportUser("alex")}},
		Clients: []oauthtest.ClientFixture{{Secret: "example-secret", Registration: oauth2.RegisteredClient{
			Client: reportClient("reports"), GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType},
			RedirectURIs: []string{origin + "/auth/callback"},
		}}},
	})
	if err != nil {
		panic(err)
	}
	server.Config.Handler = issuer
	server.StartTLS()
	return server
}

func showSession(result *httptest.ResponseRecorder) {
	if result.Code != http.StatusOK {
		panic("expected a session response")
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(result.Body.Bytes(), &fields); err != nil {
		panic(err)
	}
	if len(fields) != 4 || fields["user"] == nil || fields["sessionExpiresIn"] == nil || fields["logoutUrl"] == nil {
		panic("unexpected session fields")
	}
	var signedIn bool
	if field := fields["isAuthenticated"]; string(field) == "null" || json.Unmarshal(field, &signedIn) != nil {
		panic("expected an authentication flag")
	}
	fmt.Println("Signed in:", signedIn, "user is null:", string(fields["user"]) == "null")
}

func exerciseBrowser(mux http.Handler, origin string, issuer *httptest.Server) {
	jar, _ := cookiejar.New(nil)
	call := func(target string, csrf bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for _, cookie := range jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
		if csrf {
			req.Header.Set("X-CSRF", "1")
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		res := rec.Result()
		defer res.Body.Close()
		jar.SetCookies(req.URL, res.Cookies())
		return rec
	}
	showSession(call(origin+"/auth/session", true))
	fmt.Println("Before sign-in:", call(origin+"/api/reports", true).Code)
	login := call(origin+"/auth/login", false)
	// The test issuer approves its seeded user and redirects to the app.
	noRedirect := &http.Client{Transport: issuer.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	approval, err := noRedirect.Get(login.Header().Get("Location"))
	if err != nil {
		panic(err)
	}
	defer approval.Body.Close()
	callback, err := approval.Location()
	if err != nil {
		panic(err)
	}
	call(callback.String(), false)

	showSession(call(origin+"/auth/session", true))
	fmt.Println("Session without CSRF header:", call(origin+"/auth/session", false).Code)
	reports := call(origin+"/api/reports", true)
	fmt.Print(reports.Code, " ", reports.Body.String())
	fmt.Println("Admin:", call(origin+"/api/admin", true).Code)
	fmt.Println("Missing CSRF header:", call(origin+"/api/reports", false).Code)
}
