package echoapp_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

func Example_echoLogin() {
	const origin = "https://app.example"
	const issuer = "https://id.example"
	ctx := context.Background()
	must := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	idp, err := tenant.New(ctx, tenant.Options{Issuer: issuer, Clock: time.Now})
	must(err)
	must(idp.AddClient(ctx, tenant.Client{ID: "web", RedirectURIs: []string{origin + "/auth/callback"}}))
	must(idp.AddUser(ctx, tenant.User{ID: "42", Username: "alex"}))
	must(idp.SignInAs("42", tenant.SignIn{}))
	transport := idp.HTTPClient()
	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		ClientID: "web", Issuer: issuer, HTTPClient: transport, Clock: time.Now,
	})
	must(err)
	sessions, err := bff.NewMemorySessionStore(time.Now, time.Hour)
	must(err)
	scope, err := oauth2.NewScope("openid")
	must(err)
	login, err := bff.New(bff.Options{Origin: origin, Client: client, Sessions: sessions, Clock: time.Now, Scope: scope})
	must(err)

	app := echo.New()
	app.Any("/auth/*", echo.WrapHandler(login))
	jar, err := cookiejar.New(nil)
	must(err)
	get := func(target string, csrf bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for _, cookie := range jar.Cookies(req.URL) {
			req.AddCookie(cookie)
		}
		if csrf {
			req.Header.Set("X-CSRF", "1")
		}
		out := httptest.NewRecorder()
		app.ServeHTTP(out, req)
		res := out.Result()
		defer res.Body.Close()
		jar.SetCookies(req.URL, res.Cookies())
		return out
	}
	start := get(origin+"/auth/login?return_to=%2Freports", false)
	if start.Code != http.StatusFound {
		panic("expected issuer redirect")
	}
	approval, err := transport.Get(start.Header().Get("Location"))
	must(err)
	defer approval.Body.Close()
	callback, err := approval.Location()
	must(err)
	result := get(callback.String(), false)
	fmt.Println(result.Code, result.Header().Get("Location"))
	fmt.Println(get(origin+"/auth/session", false).Code)
	session := get(origin+"/auth/session", true)
	var view struct {
		IsAuthenticated bool
		User            struct {
			Iss string
			Sub string
		}
	}
	must(json.Unmarshal(session.Body.Bytes(), &view))
	fmt.Println(session.Code, view.IsAuthenticated, view.User.Iss == issuer, view.User.Sub)
	// Output:
	// 302 https://app.example/reports
	// 403
	// 200 true true 42
}
