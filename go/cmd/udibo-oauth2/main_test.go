package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/udibo/oauth2/go"
)

func TestKeyCommands(t *testing.T) {
	now := func() time.Time { return time.Unix(1000, 0) }
	var out, info bytes.Buffer
	if err := run([]string{"oidc", "keygen"}, &out, &info, now); err != nil {
		t.Fatal(err)
	}
	old, err := oauth2.ImportSigningKey(out.Bytes())
	if err != nil || old.Algorithm != "ES256" {
		t.Fatal("generated key", err)
	}
	if strings.Contains(info.String(), "\"d\"") {
		t.Fatal("private data on stderr")
	}
	rs, err := oauth2.GenerateSigningKey("RS256")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]any{old, rs})
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(source, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(source, 0640); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"oidc", "rotate", "--keys", source, "--out", source, "--token-lifetime", "60", "--alg=RS256"}
	out.Reset()
	info.Reset()
	if err := run(args, &out, &info, now); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 || !strings.Contains(info.String(), "1970-01-01T00:22:40.000Z") {
		t.Fatal("stdout or removal time")
	}
	if runtime.GOOS == "linux" && !strings.Contains(info.String(), "it had mode 640. Restore") {
		t.Fatal("missing prior mode warning")
	}
	content, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	set, err := parseSet(content)
	if err != nil || len(set.Current) != 2 || len(set.Previous) != 1 {
		t.Fatal(err)
	}
	current, err := oauth2.ImportSigningKey(set.Current[1])
	if err != nil || current.KeyID == rs.KeyID || current.Algorithm != "RS256" {
		t.Fatal("replacement", err)
	}
	previous, err := oauth2.ImportSigningKey(set.Previous[0])
	if err != nil || previous.KeyID != rs.KeyID {
		t.Fatal("retired key", err)
	}
	unchanged, err := oauth2.ImportSigningKey(set.Current[0])
	if err != nil || unchanged.KeyID != old.KeyID {
		t.Fatal("changed default key", err)
	}
	fi, err := os.Stat(source)
	if err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
		t.Fatal("output permissions", err)
	}
	for _, bad := range [][]string{{"oidc", "rotate", "--keys", source, "--token-lifetime", "10"}, {"oidc", "rotate", "--keys", source, "--out", source, "--token-lifetime", "0"}, {"oidc", "keygen", "--invalid", "sensitive-argument"}} {
		out.Reset()
		info.Reset()
		e := run(bad, &out, &info, now)
		if e == nil || out.Len() != 0 || strings.Contains(e.Error()+info.String(), "sensitive-argument") {
			t.Fatal("bad args")
		}
	}
	if err := os.WriteFile(source+".lock", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(args, &out, &info, now); err == nil || !strings.Contains(err.Error(), source+".lock") {
		t.Fatal("wrote to locked destination, or did not name the lock to remove", err)
	}
	after, err := os.ReadFile(source)
	if err != nil || !bytes.Equal(content, after) {
		t.Fatal("failed rotation changed the file", err)
	}
}
func TestSymlinkOutput(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "key")
	link := filepath.Join(dir, "out")
	if err := os.WriteFile(source, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(source, link); err != nil {
		t.Skip("symlink unavailable")
	}
	var out bytes.Buffer
	err := run([]string{"oidc", "rotate", "--out", link, "--keys", source, "--token-lifetime=1"}, &out, &out, func() time.Time { return time.Time{} })
	if err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatal("symlink was not refused", err)
	}
}

func TestSubcommandHelpAndVersion(t *testing.T) {
	for _, tc := range []struct {
		args         []string
		want, absent string
	}{
		{[]string{"idp", "dev", "--help"}, "--admin-token", "oidc rotate"},
		{[]string{"oidc", "keygen", "-h"}, "--alg", "--keys"},
		{[]string{"oidc", "rotate", "--help"}, "--keys", "idp dev"},
		{[]string{"-V"}, "udibo-oauth2 ", "--alg"},
	} {
		var out bytes.Buffer
		if err := run(tc.args, &out, io.Discard, time.Now); err != nil || !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), tc.absent) {
			t.Fatal(tc.args, err, out.String())
		}
	}
}

func TestRotationDiagnostics(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "issuer.json")
	args := []string{"oidc", "rotate", "--keys", key, "--token-lifetime=60", "--stdout"}
	for _, tc := range []struct{ raw, want string }{
		{`{"kty":"EC","crv":"P-384","d":"private-value"}`, "current[0] has no alg"},
		{`{"kty":"RSA","d":"private-value"}`, "the key to rotate is not a valid RS256 private JWK"},
		{`{"kty":"EC","crv":"P-256","d":"private-value"}`, "the key to rotate is not a valid ES256 private JWK"},
		{`{"kty":"EC","alg":"private-value"}`, "invalid current signing algorithm"},
	} {
		if err := os.WriteFile(key, []byte(tc.raw), 0600); err != nil {
			t.Fatal(err)
		}
		var out, info bytes.Buffer
		err := run(args, &out, &info, time.Now)
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "private-value") || out.Len() != 0 || info.Len() != 0 {
			t.Fatal("unsafe or incorrect key diagnostic")
		}
	}
	err := run(append(args, "--out", dir), io.Discard, io.Discard, time.Now)
	if err == nil || err.Error() != "--out must be a regular file or a new path" {
		t.Fatal(err)
	}
}
