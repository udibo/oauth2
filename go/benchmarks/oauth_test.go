package benchmarks

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/bff"
	"github.com/udibo/oauth2/go/identity"
)

const issuer = "https://auth.example.com"
const origin = "https://api.example.com"

type client string

func (c client) ClientID() string { return string(c) }

type user string

func (u user) UserID() string { return string(u) }

var lookup = oauth2.ModelLookup{
	Client: func(_ context.Context, id string) (oauth2.Client, error) { return client(id), nil },
	User:   func(_ context.Context, id string) (oauth2.User, error) { return user(id), nil },
}

func check(b *testing.B, err error) {
	b.Helper()
	if err != nil {
		b.Fatal(err)
	}
}

func resource(b *testing.B, name string) func(int) {
	key, err := oauth2.GenerateSigningKey("ES256")
	check(b, err)
	keys, err := oauth2.NewSigningKeys(key)
	check(b, err)
	published := []any{}
	if name == "SixteenKeys" {
		for range 15 {
			other, err := oauth2.GenerateSigningKey("ES256")
			check(b, err)
			published = append(published, other.Public())
		}
	}
	published = append(published, key.Public())
	var fetches atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": published})
	}))
	b.Cleanup(server.Close)
	reader, err := oauth2.NewJWKSTokenReader(oauth2.JWKSOptions{Issuer: issuer, Audience: origin, JWKSURL: server.URL, AllowLoopbackHTTP: true, Clock: time.Now, Lookup: lookup})
	check(b, err)
	opts := oauth2.ResourceServerOptions{Services: &oauth2.ResourceContext{Origin: origin, Tokens: reader}, Clock: time.Now}
	now := time.Now().Unix()
	claims := map[string]any{"iss": issuer, "aud": origin, "sub": "user-1", "client_id": "client-1", "jti": "token-1", "iat": now - 60, "exp": now + 3600, "scope": "read write"}
	proof, err := oauth2.NewDPoPKey()
	check(b, err)
	if name == "DPoP" {
		opts.Replay = oauth2.NewMemoryDPoPReplayStore(time.Now)
		claims["cnf"] = map[string]string{"jkt": proof.Thumbprint()}
	}
	if name == "Expired" {
		claims["exp"] = now - 45
	}
	api, err := oauth2.NewResourceServer(opts)
	check(b, err)
	token, err := keys.SignJWT("ES256", "at+jwt", claims)
	check(b, err)
	if name == "Signature" {
		parts := strings.Split(token, ".")
		hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		check(b, err)
		r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
		pub := key.Public().Key.(*ecdsa.PublicKey)
		return func(int) {
			if !ecdsa.Verify(pub, hash[:], r, s) {
				b.Fatal("signature")
			}
		}
	}
	_, err = reader.GetToken(b.Context(), token)
	check(b, err)
	req := httptest.NewRequest("GET", origin+"/", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	var proofs []string
	switch name {
	case "DPoP":
		req.Header.Set("Authorization", "DPoP "+token)
		for i := 0; i < b.N; i++ {
			p, err := proof.Proof(time.Now, "GET", origin+"/", token, "")
			check(b, err)
			proofs = append(proofs, p)
		}
	case "Missing":
		req.Header.Del("Authorization")
	case "Broken":
		req.Header.Set("Authorization", "Bearer broken")
	}
	want := map[string]string{"Missing": "access_denied", "Broken": "invalid_token", "Expired": "invalid_token"}[name]
	b.Cleanup(func() {
		if fetches.Load() != 1 {
			b.Fatal("unexpected JWKS fetch count", fetches.Load())
		}
	})
	ctx := b.Context()
	return func(i int) {
		if proofs != nil {
			req.Header.Set("DPoP", proofs[i])
		}
		found, err := api.Authenticate(ctx, req)
		if want != "" {
			var protocol *oauth2.Error
			if found != nil || !errors.As(err, &protocol) || protocol.Code() != want {
				b.Fatal("unexpected refusal", err)
			}
			return
		}
		if err != nil || found == nil {
			b.Fatal("unexpected authentication result", err)
		}
	}
}

type clients struct{}

func (clients) LookupClient(_ context.Context, id string) (*oauth2.RegisteredClient, error) {
	if id != "client-1" {
		return nil, nil
	}
	return &oauth2.RegisteredClient{Client: client(id), Owner: user("user-1"), GrantTypes: []oauth2.GrantType{oauth2.AuthorizationCodeGrantType, oauth2.RefreshTokenGrantType, oauth2.ClientCredentialsGrantType}, RedirectURIs: []string{origin + "/cb"}}, nil
}
func (clients) VerifyClientSecret(_ context.Context, _ oauth2.Client, value string) (bool, error) {
	actual, want := sha256.Sum256([]byte(value)), sha256.Sum256([]byte("secret"))
	return subtle.ConstantTimeCompare(actual[:], want[:]) == 1, nil
}

func grants(b *testing.B, name string) func(int) {
	store, err := oauth2.NewMemoryTokenStore(time.Now, lookup)
	check(b, err)
	service := oauth2.ServerServices{Clock: time.Now, Clients: clients{}, Tokens: store, RefreshTokens: store, AuthorizationCodes: store}
	api, err := oauth2.NewAuthorizationServer(oauth2.AuthorizationServerOptions{Issuer: issuer, Services: service, IsPublicSuffix: oauth2.IsPublicSuffix, AuthorizationCode: &oauth2.AuthorizationCodeGrant{Approve: func(context.Context, *http.Request, oauth2.AuthorizationPrompt) (oauth2.AuthorizationApproval, error) {
		return oauth2.AuthorizationApproval{}, nil
	}}, RefreshToken: &oauth2.RefreshTokenGrant{}, ClientCredentials: &oauth2.ClientCredentialsGrant{}})
	check(b, err)
	sub := oauth2.GrantSubject{Client: client("client-1"), User: user("user-1")}
	requests := make([]*http.Request, b.N)
	for i := range requests {
		v := rand.Text()
		body := "grant_type=client_credentials"
		switch name {
		case "Code":
			verifier := oauth2.NewVerifier()
			check(b, store.SaveAuthorizationCode(b.Context(), oauth2.AuthorizationCode{GrantSubject: sub, Code: oauth2.MustSecret(v), Challenge: oauth2.S256Challenge(verifier), ChallengeMethod: "S256", RedirectURI: origin + "/cb", RedirectURIOmitted: true, ExpiresAt: time.Now().Add(10 * time.Minute)}))
			body = "grant_type=authorization_code&code=" + v + "&code_verifier=" + verifier
		case "Refresh":
			check(b, store.Save(b.Context(), oauth2.Token{AccessTokenRequest: oauth2.AccessTokenRequest{GrantSubject: sub}, AccessToken: oauth2.MustSecret(rand.Text()), Refresh: &oauth2.RefreshCredential{Value: oauth2.MustSecret(v), FamilyID: rand.Text(), FamilyCreatedAt: new(time.Now())}}))
			body = "grant_type=refresh_token&refresh_token=" + v
		}
		req := httptest.NewRequest("POST", issuer+"/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-1", "secret")
		requests[i] = req
	}
	return func(i int) {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, requests[i])
		if w.Code != 200 {
			b.Fatal(w.Code, w.Body.String())
		}
	}
}

func cookie(b *testing.B) func(int) {
	secret := make([]byte, 32)
	rand.Read(secret)
	keys, err := bff.NewCookieKeys([][]byte{secret}, "", time.Now)
	check(b, err)
	now := time.Now().UnixMilli()
	value, err := keys.SealSession(bff.Session{CreatedAt: now, UpdatedAt: now, Tokens: bff.TokenBundle{AccessToken: oauth2.MustSecret("access"), TokenType: "Bearer"}, RefreshToken: oauth2.MustSecret("refresh"), User: map[string]json.RawMessage{"sub": json.RawMessage(`"user-1"`)}})
	check(b, err)
	return func(int) {
		s, err := keys.OpenSession(value, time.Hour)
		if err != nil || s == nil {
			b.Fatal("session rejected", err)
		}
		if _, err := keys.SealSession(*s); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkOAuth(b *testing.B) {
	for _, name := range []string{"Bearer", "SixteenKeys", "Signature", "DPoP", "Code", "Refresh", "Credentials", "Cookie", "Missing", "Broken", "Expired", "Password"} {
		b.Run(name, func(b *testing.B) {
			var op func(int)
			switch name {
			case "Code", "Refresh", "Credentials":
				op = grants(b, name)
			case "Cookie":
				op = cookie(b)
			case "Password":
				op = func(int) { _, err := (identity.PBKDF2PasswordHasher{}).Hash(b.Context(), "benchmark"); check(b, err) }
			default:
				op = resource(b, name)
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				op(i)
			}
		})
	}
}

func BenchmarkRetained(b *testing.B) {
	op := resource(b, "Bearer")
	for range 10000 {
		op(0)
	}
	var stats runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&stats)
	start := stats.HeapAlloc
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		op(0)
	}
	b.StopTimer()
	runtime.GC()
	runtime.ReadMemStats(&stats)
	runtime.KeepAlive(op)
	b.ReportMetric(float64(int64(stats.HeapAlloc)-int64(start)), "live-B")
}
