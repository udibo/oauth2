package serverharness

import (
	"crypto/sha256"
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/contracttest"
)

func TestClientAuthenticationContract(t *testing.T) {
	registry := registrations{
		"public": {registration: oauth2.RegisteredClient{Client: clientID("public"), Public: true}},
		"web":    {registration: oauth2.RegisteredClient{Client: clientID("web")}, hash: sha256.Sum256([]byte("issued"))},
	}
	contracttest.ClientAuthentication(t, registry, "public", "web", "issued", "unknown")
}
