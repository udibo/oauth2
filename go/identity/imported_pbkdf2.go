package identity

import (
	"context"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"hash"
	"regexp"
	"strconv"
	"strings"
)

var passlibPBKDF2 = regexp.MustCompile(`^\$pbkdf2(?:-(sha1|sha256|sha512))?\$([1-9][0-9]{0,9})\$([./A-Za-z0-9]+)\$([./A-Za-z0-9]+)$`)

// PBKDF2Verifier checks imported Django, PHC or passlib credentials. Name overrides
// the default verifier ID "pbkdf2". New credentials use PBKDF2PasswordHasher.
type PBKDF2Verifier struct{ Name string }

// ID returns Name, or "pbkdf2" when Name is empty.
func (v PBKDF2Verifier) ID() string {
	if v.Name == "" {
		return "pbkdf2"
	}
	return v.Name
}

// CanVerify reports whether encoded is a Django or PHC PBKDF2 hash.
func (PBKDF2Verifier) CanVerify(encoded string) bool {
	_, ok := parseImportedPBKDF2(encoded)
	return ok
}

// Verify checks password against encoded in constant time.
func (PBKDF2Verifier) Verify(ctx context.Context, password, encoded string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	p, ok := parseImportedPBKDF2(encoded)
	if !ok {
		return false, nil
	}
	key, err := pbkdf2.Key(p.digest, password, p.salt, p.iterations, len(p.checksum))
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return subtle.ConstantTimeCompare(key, p.checksum) == 1, nil
}

type importedPBKDF2 struct {
	digest         func() hash.Hash
	iterations     int
	salt, checksum []byte
}

func parseImportedPBKDF2(encoded string) (p importedPBKDF2, ok bool) {
	if len(encoded) > 2048 {
		return p, false
	}
	var algorithm, rounds string
	switch {
	case strings.HasPrefix(encoded, "pbkdf2_"):
		fields := strings.Split(encoded, "$")
		if len(fields) != 4 {
			return p, false
		}
		algorithm = strings.TrimPrefix(fields[0], "pbkdf2_")
		rounds = fields[1]
		p.salt = []byte(fields[2])
		sum, err := decodePasswordBase64(fields[3], true)
		if err != nil {
			return p, false
		}
		p.checksum = sum
	case passlibPBKDF2.MatchString(encoded):
		fields := passlibPBKDF2.FindStringSubmatch(encoded)
		algorithm, rounds = fields[1], fields[2]
		if algorithm == "" {
			algorithm = "sha1"
		}
		salt, err := decodePasswordBase64(strings.ReplaceAll(fields[3], ".", "+"), false)
		if err != nil {
			return p, false
		}
		sum, err := decodePasswordBase64(strings.ReplaceAll(fields[4], ".", "+"), false)
		if err != nil {
			return p, false
		}
		p.salt, p.checksum = salt, sum
	case strings.HasPrefix(encoded, "$pbkdf2-"):
		h, err := parsePHC(encoded, true)
		if err != nil || h.Version != nil || len(h.Params) != 1 || len(h.Salt) == 0 {
			return p, false
		}
		algorithm = strings.TrimPrefix(h.ID, "pbkdf2-")
		rounds = h.Params["i"]
		if rounds == "" {
			rounds = h.Params["rounds"]
		}
		p.salt, p.checksum = h.Salt, h.Hash
	default:
		return p, false
	}
	switch algorithm {
	case "sha1":
		p.digest = sha1.New // Compatibility with stored imports.
	case "sha256":
		p.digest = sha256.New
	case "sha512":
		p.digest = sha512.New
	default:
		return p, false
	}
	if len(p.salt) > 1024 || len(p.checksum) < 16 || len(p.checksum) > 64 {
		return p, false
	}
	n, err := strconv.ParseUint(rounds, 10, 32)
	blockSize := p.digest().Size()
	blocks := (len(p.checksum) + blockSize - 1) / blockSize
	iterationCost := 1
	if algorithm == "sha512" {
		iterationCost = 2
	}
	if err != nil || n == 0 || n > uint64(2_000_000/(blocks*iterationCost)) {
		return p, false
	}
	p.iterations = int(n)
	return p, true
}
