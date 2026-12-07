package identity_test

import (
	"testing"

	"github.com/udibo/oauth2/go/identity"
)

func FuzzParsePHC(f *testing.F) {
	for _, seed := range []string{
		"$pbkdf2-sha256$i=600000$c2FsdHNhbHRzYWx0c2FsdA$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
		"$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$aGFzaA",
		"$scrypt$ln=15,r=8,p=1$c2FsdA$aGFzaA",
		"$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234",
		"", "$", "$$$$", "$pbkdf2-sha256$i=99999999999999999999$$",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		_, _ = identity.ParsePHC(value)
	})
}
