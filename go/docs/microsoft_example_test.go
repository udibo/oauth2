package docs_test

import (
	"fmt"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity/external"
	"github.com/udibo/oauth2/go/oauthcrypto"
)

func Example_microsoft() {
	secret, err := oauthcrypto.RandomToken(32)
	if err != nil {
		panic(err)
	}
	provider, err := external.NewMicrosoftProvider(external.MicrosoftOptions{
		Audience: "common", ClientID: "demo-web",
		ClientSecret: oauth2.MustSecret(secret), Clock: time.Now,
	})
	if err != nil {
		panic(err)
	}
	info := provider.Info()
	fmt.Println(info.ID, info.UsesPKCE, info.UsesNonce)
	// Output: microsoft true true
}
