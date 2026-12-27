package oauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

type deviceClients struct{ authRegistry }

func (*deviceClients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if id != "app" {
		return nil, nil
	}
	return &oauth2.RegisteredClient{Client: registeredClient(id), Public: true, GrantTypes: []oauth2.GrantType{oauth2.DeviceCodeGrantType}}, nil
}

func TestDeviceCodeGeneration(t *testing.T) {
	t.Run("[contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]", func(t *testing.T) {
		store, _, now := memoryFixture(t)
		server, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: "https://issuer.example", Services: oauth2.ServerServices{Clock: now, Clients: &deviceClients{}, Tokens: store, DeviceCodes: store}, DeviceCode: &oauth2.DeviceCodeGrant{Lifetime: 30 * time.Minute, VerificationURI: "https://issuer.example/verify"}})
		if err != nil {
			t.Fatal(err)
		}
		seenDevice, seenUser := map[string]bool{}, map[string]bool{}
		for range 2 {
			r := httptest.NewRequest("POST", "/device_authorization", strings.NewReader("client_id=app&scope=read"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			server.ServeHTTP(w, r)
			var result struct {
				Device string `json:"device_code"`
				User   string `json:"user_code"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Device == "" || result.User == "" || oauth2.IsSecretPlaceholder(result.Device) || oauth2.IsSecretPlaceholder(result.User) || seenDevice[result.Device] || seenUser[result.User] {
				t.Fatal("endpoint returned a missing or repeated credential")
			}
			seenDevice[result.Device] = true
			seenUser[result.User] = true
		}
	})
}

type deviceFailure struct {
	*oauth2.MemoryTokenStore
	failure error
	commit  bool
}

func (s *deviceFailure) ExchangeDeviceCode(ctx context.Context, presented string, d oauth2.DeviceAuthorization, t oauth2.Token) (oauth2.CodeExchange, error) {
	if s.failure == nil || s.commit {
		out, err := s.MemoryTokenStore.ExchangeDeviceCode(ctx, presented, d, t)
		if err != nil || s.failure == nil {
			return out, err
		}
	}
	return oauth2.CodeExchange{}, s.failure
}
func TestDeviceExchangeAfterStoreFailure(t *testing.T) {
	denied, _ := oauth2.NewError(oauth2.ErrorOptions{Code: "invalid_scope"})
	for _, tc := range []struct {
		name         string
		fault        error
		commit       bool
		first, retry string
	}{
		{"wrapped refusal", fmt.Errorf("store: %w", denied), false, "server_error", "slow_down"},
		{"before commit", errors.New("storage unavailable"), false, "server_error", "slow_down"},
		{"after commit", errors.New("ack lost"), true, "server_error", "invalid_grant"},
		{"refused", denied, false, "invalid_scope", "invalid_grant"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			current := time.Unix(4000, 0)
			now := func() time.Time { return current }
			_, sub, _ := memoryFixture(t)
			mem, err := oauth2.NewMemoryTokenStore(now, oauth2.ModelLookup{Client: func(context.Context, string) (oauth2.Client, error) { return sub.Client, nil }, User: func(context.Context, string) (oauth2.User, error) { return sub.User, nil }})
			if err != nil {
				t.Fatal(err)
			}
			store := &deviceFailure{mem, tc.fault, tc.commit}
			p, _ := oauth2.NewDefaultTokenPolicy(oauth2.TokenPolicyOptions{Clock: now})
			svc := oauth2.ServerServices{Clock: now, Clients: &deviceClients{}, Tokens: store, DeviceCodes: store, Generator: oauth2.OpaqueTokenGenerator{}, Policy: p}
			c := &oauth2.AuthenticatedClient{Registration: &oauth2.RegisteredClient{Client: sub.Client, Public: true}, Method: oauth2.AuthNone}
			ctx := t.Context()
			if err := store.SaveDeviceAuthorization(ctx, oauth2.DeviceAuthorization{GrantSubject: sub, DeviceCode: oauth2.MustSecret("device"), UserCode: oauth2.MustSecret("user"), Authorized: true, Interval: 5 * time.Second, ExpiresAt: now().Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
			poll := func() (*oauth2.Token, error) {
				return (oauth2.DeviceCodeGrant{}).Exchange(ctx, svc, c, oauth2.GrantRequest{Form: url.Values{"device_code": {"device"}}})
			}
			for _, want := range []string{tc.first, tc.retry} {
				got, err := poll()
				if got != nil || err == nil || oauth2.ProtocolError(err).Code() != want {
					t.Fatalf("want %s, got %v", want, err)
				}
				store.failure = nil
			}
			if tc.retry == "slow_down" {
				current = current.Add(10 * time.Second)
				got, err := poll()
				if err != nil || got == nil {
					t.Fatalf("device code lost on retry: %v", err)
				}
			}
		})
	}
}
