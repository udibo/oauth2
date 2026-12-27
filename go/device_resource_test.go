package oauth2_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestDeviceAuthorizationRefusesResourceItCannotBind(t *testing.T) {
	store, _, now := memoryFixture(t)
	server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Clock: now, Clients: &deviceClients{}, Tokens: store, DeviceCodes: store, ResourcePolicy: func(context.Context, oauth2.GrantSubject, string, oauth2.GrantType) (bool, error) { return true, nil }}, DeviceCode: &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: "https://issuer.example/verify"}})
	if err != nil {
		t.Fatal(err)
	}
	for body, want := range map[string]int{"client_id=app&scope=read": 200, "client_id=app&scope=read&resource=https%3A%2F%2Fapi.example%2F": 400} {
		r := httptest.NewRequest("POST", "/device_authorization", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != want || want == 400 && !strings.Contains(w.Body.String(), "invalid_target") {
			t.Error(body, w.Code, w.Body.String())
		}
	}
}
