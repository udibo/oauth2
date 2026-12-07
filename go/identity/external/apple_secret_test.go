package external

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"github.com/udibo/oauth2/go"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestAppleClientSecret(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1000, 999999999)
	renew := 10 * time.Second
	o := AppleClientSecretOptions{TeamID: "team", KeyID: "one", ClientID: "client", PrivateKey: oauth2.MustSecret(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))),
		Clock: func() time.Time { return now }, Lifetime: time.Minute, RenewBefore: &renew}
	factory, err := NewAppleClientSecretFactory(o)
	if err != nil {
		t.Fatal(err)
	}
	results := make([]string, 12)
	var group sync.WaitGroup
	for i := range results {
		group.Go(func() {
			val, err := factory(t.Context())
			if err != nil {
				t.Error(err)
			}
			results[i] = val
		})
	}
	group.Wait()
	for _, v := range results {
		if v != results[0] {
			t.Fatal("concurrent callers minted different assertions")
		}
	}
	check := func(val string) {
		t.Helper()
		sig, err := jose.ParseSignedCompact(val, []jose.SignatureAlgorithm{jose.ES256})
		if err != nil {
			t.Fatal(err)
		}
		if sig.Signatures[0].Protected.KeyID != "one" {
			t.Fatal("wrong Apple key ID")
		}
		raw, err := sig.Verify(key.Public())
		if err != nil {
			t.Fatal(err)
		}
		var c struct {
			Iss, Sub, Aud string
			Iat, Exp      int64
		}
		if err := json.Unmarshal(raw, &c); err != nil || c.Iss != "team" || c.Sub != "client" || c.Aud != AppleAudience || c.Iat != now.Unix() || c.Exp != now.Unix()+60 {
			t.Fatal(c, err)
		}
	}
	check(results[0])
	now = now.Add(49 * time.Second)
	if val, err := factory(t.Context()); err != nil || val != results[0] {
		t.Fatal("renewed early", err)
	}
	now = now.Add(time.Second)
	val, err := factory(t.Context())
	if err != nil || val == results[0] {
		t.Fatal("missed renewal", err)
	}
	check(val)
	now = now.Add(-time.Hour)
	val, err = factory(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	check(val)
	o.PrivateKey = oauth2.MustSecret(base64.StdEncoding.EncodeToString(der))
	if val, err := GenerateAppleClientSecret(t.Context(), o); err != nil {
		t.Fatal(err)
	} else {
		check(val)
	}
	o.Lifetime = MaxAppleClientSecretLifetime + time.Second
	if _, err := NewAppleClientSecretFactory(o); err == nil {
		t.Fatal("accepted excessive lifetime")
	}
	o.Lifetime = time.Minute
	wrong, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.MarshalPKCS8PrivateKey(wrong)
	if err != nil {
		t.Fatal(err)
	}
	o.PrivateKey = oauth2.MustSecret(base64.StdEncoding.EncodeToString(der))
	if _, err := NewAppleClientSecretFactory(o); err == nil {
		t.Fatal("accepted wrong curve")
	}
}
