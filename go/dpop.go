package oauth2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

// DPoPKey signs ES256 proofs. An application retains a key for the lifetime
// of the tokens bound to it.
type DPoPKey struct {
	signer     jose.Signer
	thumbprint string
}

func NewDPoPKey() (*DPoPKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return DPoPKeyFromPrivate(key)
}

func DPoPKeyFromPrivate(key *ecdsa.PrivateKey) (*DPoPKey, error) {
	if key == nil || key.Curve != elliptic.P256() {
		return nil, errors.New("DPoP requires a P-256 private key")
	}
	// Marshal and import a private copy, keeping later caller mutations isolated.
	encoded, err := key.Bytes()
	if err != nil {
		return nil, err
	}
	owned, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), encoded)
	if err != nil {
		return nil, err
	}
	pub := jose.JSONWebKey{Key: &owned.PublicKey}
	thumb, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	opts := new(jose.SignerOptions).WithType("dpop+jwt").WithHeader("jwk", pub)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: owned}, opts)
	if err != nil {
		return nil, err
	}
	return &DPoPKey{signer: signer, thumbprint: base64.RawURLEncoding.EncodeToString(thumb)}, nil
}
func (k *DPoPKey) Thumbprint() string { return k.thumbprint }

func proofURI(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") || strings.Contains(raw, "\\") {
		return "", errors.New("invalid proof target")
	}
	name := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		name = net.JoinHostPort(name, port)
	} else if strings.Contains(name, ":") {
		name = "[" + name + "]"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	return u.Scheme + "://" + name + path, nil
}
func tokenHash(raw string) string {
	h := sha256.Sum256([]byte(raw))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (k *DPoPKey) Proof(clock Clock, method, target, access, nonce string) (string, error) {
	if k == nil || k.signer == nil || clock == nil || method == "" {
		return "", errors.New("invalid DPoP signer or target")
	}
	uri, err := proofURI(target)
	if err != nil {
		return "", err
	}
	claims := map[string]any{"jti": NewVerifier(), "htm": method, "htu": uri, "iat": clock().Unix()}
	if access != "" {
		claims["ath"] = tokenHash(access)
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	obj, err := k.signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return obj.CompactSerialize()
}

// DPoPNoncePolicy validates a nonce or returns a fresh challenge value.
type DPoPNoncePolicy func(context.Context, string) (accepted bool, challenge string, err error)

type DPoPVerifier struct {
	Nonce  DPoPNoncePolicy
	Clock  Clock
	Replay DPoPReplayStore
}

// Verify checks the signature, proof target, time window and optional access
// token hash/key binding before atomically spending the proof's unique ID.
// target is the deployment's trusted public URL.
func (v DPoPVerifier) Verify(ctx context.Context, proof, method, target, access, boundThumbprint string) (string, error) {
	if v.Clock == nil || v.Replay == nil {
		return "", errors.New("DPoP verifier needs a clock and replay store")
	}
	invalid, _ := NewError(ErrorOptions{Code: "invalid_dpop_proof"})
	uri, err := proofURI(target)
	if err != nil {
		return "", err
	}
	h, _, ok := strings.Cut(proof, ".")
	if !ok || len(proof) > 16384 || strings.Count(proof, ".") != 2 {
		return "", invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(h)
	if err != nil {
		return "", invalid
	}
	header, err := readMembers(raw)
	if err != nil || memberString(header, "typ") != "dpop+jwt" || memberString(header, "alg") != "ES256" || header["crit"] != nil || header["b64"] != nil {
		return "", invalid
	}
	members, err := readMembers(header["jwk"])
	if err != nil || memberString(members, "kty") != "EC" || memberString(members, "crv") != "P-256" {
		return "", invalid
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"} {
		if members[name] != nil {
			return "", invalid
		}
	}
	var key jose.JSONWebKey
	if err = json.Unmarshal(header["jwk"], &key); err != nil || !matchesJWK(&key, "ES256") {
		return "", invalid
	}
	obj, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return "", invalid
	}
	payload, err := obj.Verify(key.Key)
	if err != nil {
		return "", invalid
	}
	data, err := readMembers(payload)
	if err != nil {
		return "", invalid
	}
	signedURI, err := proofURI(memberString(data, "htu"))
	if err != nil || signedURI != uri || memberString(data, "htm") != method {
		return "", invalid
	}
	id := memberString(data, "jti")
	issued, ok := numericDate(data["iat"])
	now := v.Clock()
	if id == "" || len(id) > 256 || !ok || issued.Before(now.Add(-60*time.Second)) || issued.After(now.Add(5*time.Second)) {
		return "", invalid
	}
	if access != "" && memberString(data, "ath") != tokenHash(access) {
		return "", invalid
	}
	if v.Nonce != nil {
		accepted, challenge, err := v.Nonce(ctx, memberString(data, "nonce"))
		if err != nil {
			return "", err
		}
		if !accepted {
			if challenge == "" || strings.ContainsAny(challenge, "\r\n") {
				return "", errors.New("invalid nonce challenge from policy")
			}
			e, _ := NewError(ErrorOptions{Code: "use_dpop_nonce", Headers: http.Header{"Dpop-Nonce": {challenge}}})
			return "", e
		}
	}
	hash, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", invalid
	}
	jkt := base64.RawURLEncoding.EncodeToString(hash)
	if boundThumbprint != "" && jkt != boundThumbprint {
		return "", invalid
	}
	spent, err := v.Replay.Spend(ctx, jkt+":"+id, issued.Add(120*time.Second))
	if err != nil {
		return "", err
	}
	if !spent {
		return "", invalid
	}
	return jkt, nil
}
