package oauthtest_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/udibo/oauth2/go/identity/passkey"
	"github.com/udibo/oauth2/go/oauthtest"
)

const testOrigin = "https://login.example.org"

var userHandle = base64.RawURLEncoding.EncodeToString([]byte("alice"))

func registration(rp string, exclude ...string) *passkey.Ceremony {
	var excluded []map[string]string
	for _, id := range exclude {
		excluded = append(excluded, map[string]string{"type": "public-key", "id": id})
	}
	return &passkey.Ceremony{ID: "c", Options: map[string]any{
		"challenge":          "challenge",
		"rp":                 map[string]string{"id": rp},
		"user":               map[string]string{"id": userHandle},
		"pubKeyCredParams":   []map[string]any{{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}},
		"excludeCredentials": excluded,
	}}
}

func assertion(rp string, allow ...string) *passkey.Ceremony {
	var allowed []map[string]string
	for _, id := range allow {
		allowed = append(allowed, map[string]string{"type": "public-key", "id": id})
	}
	return &passkey.Ceremony{ID: "c", Options: map[string]any{"challenge": "challenge", "rpId": rp, "allowCredentials": allowed}}
}

func authenticator(t *testing.T, o oauthtest.PasskeyAuthenticatorOptions) *oauthtest.PasskeyAuthenticator {
	t.Helper()
	if o.Origin == "" {
		o.Origin = testOrigin
	}
	a, err := oauthtest.NewPasskeyAuthenticator(o)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestNewPasskeyAuthenticatorRefusesBadOriginsAndAlgorithms(t *testing.T) {
	for name, o := range map[string]oauthtest.PasskeyAuthenticatorOptions{
		"http origin":       {Origin: "http://login.example.org"},
		"origin with path":  {Origin: testOrigin + "/path"},
		"origin with user":  {Origin: "https://user@login.example.org"},
		"unparsable origin": {Origin: "https://%zz"},
		"no algorithms":     {Origin: testOrigin, Algorithms: []passkey.Algorithm{}},
		"RS256":             {Origin: testOrigin, Algorithms: []passkey.Algorithm{-257}},
	} {
		if _, err := oauthtest.NewPasskeyAuthenticator(o); err == nil {
			t.Error(name, "accepted")
		}
	}
}

func TestPasskeyRegistrationRefusesCeremoniesItCannotAnswer(t *testing.T) {
	a := authenticator(t, oauthtest.PasskeyAuthenticatorOptions{})
	noChallenge := registration("example.org")
	delete(noChallenge.Options, "challenge")
	badUser := registration("example.org")
	badUser.Options["user"] = map[string]string{"id": "not base64!"}
	longUser := registration("example.org")
	longUser.Options["user"] = map[string]string{"id": base64.RawURLEncoding.EncodeToString(make([]byte, 65))}
	unmarshalable := registration("example.org")
	unmarshalable.Options["bad"] = make(chan int)
	mistyped := registration("example.org")
	mistyped.Options["challenge"] = 7
	cases := map[string]struct {
		c       *passkey.Ceremony
		options oauthtest.RegistrationOptions
	}{
		"nil ceremony":          {nil, oauthtest.RegistrationOptions{}},
		"options not JSON":      {unmarshalable, oauthtest.RegistrationOptions{}},
		"options wrong shape":   {mistyped, oauthtest.RegistrationOptions{}},
		"no challenge":          {noChallenge, oauthtest.RegistrationOptions{}},
		"other RP":              {registration("other.example"), oauthtest.RegistrationOptions{}},
		"public suffix RP":      {registration("org"), oauthtest.RegistrationOptions{}},
		"bad user handle":       {badUser, oauthtest.RegistrationOptions{}},
		"long user handle":      {longUser, oauthtest.RegistrationOptions{}},
		"origin outside RP":     {registration("example.org"), oauthtest.RegistrationOptions{Origin: "https://evil.example"}},
		"origin over http":      {registration("example.org"), oauthtest.RegistrationOptions{Origin: "http://login.example.org"}},
		"origin with path":      {registration("example.org"), oauthtest.RegistrationOptions{Origin: testOrigin + "/x"}},
		"algorithm not listed":  {registration("example.org"), oauthtest.RegistrationOptions{Algorithm: passkey.EdDSA}},
		"unencodable statement": {registration("example.org"), oauthtest.RegistrationOptions{AttestationStatement: map[string]any{"x": make(chan int)}}},
	}
	for name, tc := range cases {
		if _, err := a.RegisterWithOptions(t.Context(), tc.c, tc.options); err == nil {
			t.Error(name, "accepted")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Register(ctx, registration("example.org")); err == nil {
		t.Error("cancelled context accepted")
	}
	if got := a.Credentials(); len(got) != 0 {
		t.Fatal("refused registrations kept credentials", got)
	}
}

func TestPasskeyRegistrationPicksTheFirstOfferedHeldAlgorithm(t *testing.T) {
	a := authenticator(t, oauthtest.PasskeyAuthenticatorOptions{Algorithms: []passkey.Algorithm{passkey.ES256, passkey.EdDSA}, UserVerified: new(false), Synced: new(false)})
	reply, err := a.RegisterWithOptions(t.Context(), registration("example.org"), oauthtest.RegistrationOptions{Origin: "https://example.org", AttestationFormat: "packed", AttestationStatement: map[string]any{"alg": -8}})
	if err != nil {
		t.Fatal(err)
	}
	var client map[string]string
	raw, _ := base64.RawURLEncoding.DecodeString(reply.Response.ClientData)
	if err := json.Unmarshal(raw, &client); err != nil || client["origin"] != "https://example.org" || client["type"] != "webauthn.create" {
		t.Fatal("client data", client, err)
	}
	if got := a.Credentials(); len(got) != 1 || got[0].Algorithm != passkey.EdDSA || got[0].RPID != "example.org" || got[0].UserHandle != userHandle {
		t.Fatal("credentials", got)
	}
	if _, err := a.Register(t.Context(), registration("example.org", reply.ID)); err == nil {
		t.Fatal("registered an excluded credential twice")
	}
	if _, err := a.Register(t.Context(), registration("login.example.org", reply.ID)); err != nil {
		t.Fatal("exclusion crossed relying parties", err)
	}
}

func TestPasskeyAssertionRefusesCeremoniesItCannotAnswer(t *testing.T) {
	a := authenticator(t, oauthtest.PasskeyAuthenticatorOptions{})
	reply, err := a.Register(t.Context(), registration("example.org"))
	if err != nil {
		t.Fatal(err)
	}
	noRP := assertion("")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	cases := map[string]struct {
		ctx     context.Context
		c       *passkey.Ceremony
		options oauthtest.AssertionOptions
	}{
		"nil ceremony":       {t.Context(), nil, oauthtest.AssertionOptions{}},
		"no RP":              {t.Context(), noRP, oauthtest.AssertionOptions{}},
		"cancelled":          {ctx, assertion("example.org"), oauthtest.AssertionOptions{}},
		"origin outside RP":  {t.Context(), assertion("example.org"), oauthtest.AssertionOptions{Origin: "https://example.com"}},
		"unknown credential": {t.Context(), assertion("example.org"), oauthtest.AssertionOptions{CredentialID: "missing"}},
		"not allowed":        {t.Context(), assertion("example.org", "other"), oauthtest.AssertionOptions{}},
		"other RP":           {t.Context(), assertion("login.example.org"), oauthtest.AssertionOptions{}},
	}
	for name, tc := range cases {
		if _, err := a.AuthenticateWithOptions(tc.ctx, tc.c, tc.options); err == nil {
			t.Error(name, "accepted")
		}
	}
	if _, err := a.Authenticate(t.Context(), assertion("example.org", reply.ID), reply.ID); err != nil {
		t.Fatal(err)
	}
}

func TestPasskeyAssertionReportsTheRequestedFlagsAndCounter(t *testing.T) {
	a := authenticator(t, oauthtest.PasskeyAuthenticatorOptions{CountSignatures: true})
	reply, err := a.Register(t.Context(), registration("example.org"))
	if err != nil {
		t.Fatal(err)
	}
	count := uint32(41)
	raw, err := a.AuthenticateWithOptions(t.Context(), assertion("example.org"), oauthtest.AssertionOptions{UserVerified: new(false), Synced: new(false), SignCount: &count})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		ID       string
		Response struct{ AuthenticatorData string }
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.ID != reply.ID {
		t.Fatal(got, err)
	}
	data, _ := base64.RawURLEncoding.DecodeString(got.Response.AuthenticatorData)
	if flags := data[32]; flags != 1 {
		t.Fatalf("flags %08b, want user presence only", flags)
	}
	if c := data[33:37]; c[3] != 41 || c[0]|c[1]|c[2] != 0 {
		t.Fatal("reported counter", c)
	}
	if creds := a.Credentials(); creds[0].Count != 1 {
		t.Fatal("held counter follows the authenticator, not the override", creds[0].Count)
	}
}
