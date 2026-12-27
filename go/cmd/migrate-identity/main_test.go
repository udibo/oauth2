package main

import (
	"os"
	"testing"
)

func TestPreviewAndWriteOldIdentityTypes(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("GOWORK", "off")
	t.Setenv("GOPROXY", "off")
	if err := os.Mkdir("identity", 0755); err != nil {
		t.Fatal(err)
	}
	const before = `package app
import auth "github.com/udibo/oauth2/go/identity"

type AttemptLimiter struct{}
var local AttemptLimiter
var a auth.AttemptLimiter = auth.RateLimiter{}
var b auth.CredentialHasher = auth.PasswordHasher{}
var c auth.AccountLockoutPolicy = auth.AccountLockout{}
`
	const after = `package app
import auth "github.com/udibo/oauth2/go/identity"

type AttemptLimiter struct{}
var local AttemptLimiter
var a auth.RateLimiter = auth.DefaultRateLimiter{}
var b auth.PasswordHasher = auth.PBKDF2PasswordHasher{}
var c auth.AccountLockout = auth.DefaultAccountLockout{}
`
	for path, data := range map[string]string{
		"go.mod": "module github.com/udibo/oauth2/go\n\ngo 1.26\n",
		"app.go": before,
		"identity/types.go": `package identity
type AttemptLimiter interface{}
type RateLimiter struct{}
type CredentialHasher interface{}
type PasswordHasher struct{}
type AccountLockoutPolicy interface{}
type AccountLockout struct{}
`,
	} {
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, write := range []bool{false, true} {
		if err := run(write); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile("app.go")
		if err != nil {
			t.Fatal(err)
		}
		want := before
		if write {
			want = after
		}
		if string(got) != want {
			t.Fatalf("write=%t, unexpected migration:\n%s", write, got)
		}
	}
}
