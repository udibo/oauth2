package oauth2_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"time"

	httperror "github.com/udibo/http-error/go"
	"github.com/udibo/oauth2/go"
)

func ExampleDirectClient_ClientCredentialsToken() {
	// The test issuer accepts the same Basic-authenticated form as a deployed issuer.
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if !ok || id != "worker" || secret != "example-secret" || r.Method != http.MethodPost || r.FormValue("grant_type") != "client_credentials" || r.FormValue("scope") != "reports.read" {
			http.Error(w, "invalid token request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"example-token","token_type":"Bearer","scope":"reports.read"}`)
	}))
	defer issuer.Close()

	client, err := oauth2.NewDirectClient(oauth2.DirectClientOptions{
		ClientID: "worker", ClientSecret: oauth2.MustSecret("example-secret"), TokenEndpoint: issuer.URL + "/token",
		HTTPClient: issuer.Client(), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	scope, err := oauth2.ParseScope("reports.read")
	if err != nil {
		panic(err)
	}
	token, err := client.ClientCredentialsToken(context.Background(), scope)
	if err != nil {
		panic(err)
	}
	fmt.Println(token.TokenType, token.Scope)
	// Output: Bearer reports.read
}

func ExampleError() {
	cause := errors.New("internal diagnostic")
	failure, err := oauth2.NewError(oauth2.ErrorOptions{Code: "server_error", Cause: cause})
	if err != nil {
		panic(err)
	}
	var problem *httperror.Error
	if errors.As(failure, &problem) {
		fmt.Println(problem.StatusCode(), errors.Is(failure, cause))
	}
	response := httptest.NewRecorder()
	if err := failure.Write(response, oauth2.ProblemDetailsFormat); err != nil {
		panic(err)
	}
	fmt.Println(response.Header().Get("Content-Type"))
	// Output:
	// 500 true
	// application/problem+json
}
