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
	"github.com/udibo/oauth2/go/internal/textlen"
)

// DPoPKey signs ES256 proofs. An application retains a key for the lifetime
// of the tokens bound to it.
type DPoPKey struct {
	signer     jose.Signer
	thumbprint string
}

// NewDPoPKey generates a P-256 key for signing DPoP proofs.
func NewDPoPKey() (*DPoPKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return DPoPKeyFromPrivate(key)
}

// DPoPKeyFromPrivate wraps an existing P-256 private key.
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

// Thumbprint returns the RFC 7638 thumbprint of the public key, the value of a
// bound token's cnf.jkt.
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

// Proof signs a DPoP proof for method and target. access, when set, binds the
// proof to that access token; nonce echoes a server-supplied nonce.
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

// DPoPSigningAlgorithms returns the algorithms accepted for proof keys.
func DPoPSigningAlgorithms() []string { return []string{"ES256"} }

// DPoPProofPolicy sets the proof time window and selects clients that require
// the configured server nonce. Resource requests pass a nil client.
type DPoPProofPolicy struct {
	// Nil selects 60 seconds for age and 5 seconds for future skew.
	MaxAge, MaxFuture *time.Duration
	NonceRequired     func(context.Context, Client) (bool, error)
}

func (p DPoPProofPolicy) window() (time.Duration, time.Duration, error) {
	age, future := 60*time.Second, 5*time.Second
	if p.MaxAge != nil {
		age = *p.MaxAge
	}
	if p.MaxFuture != nil {
		future = *p.MaxFuture
	}
	if age < 0 || future < 0 {
		return 0, 0, errors.New("negative DPoP time window")
	}
	return age, future, nil
}

func (p DPoPProofPolicy) snapshot(replay DPoPReplayStore, nonce DPoPNoncePolicy) (DPoPProofPolicy, error) {
	if replay == nil && (nonce != nil || p.MaxAge != nil || p.MaxFuture != nil) || p.NonceRequired != nil && nonce == nil {
		return p, errors.New("DPoP policy requires a replay store and a nonce provider when selecting clients")
	}
	_, _, err := p.window()
	p.MaxAge, p.MaxFuture = copyPtr(p.MaxAge), copyPtr(p.MaxFuture)
	return p, err
}

// DPoPProofTarget binds the proof to the deployment's trusted public URL,
// request method, presented access token and expected holder. Client is only
// supplied by the token endpoint after authenticating the client.
type DPoPProofTarget struct {
	Method, URL, AccessToken, BoundThumbprint string
	Client                                    Client
}

// DPoPProof contains the verified public key and its RFC 7638 thumbprint.
type DPoPProof struct {
	Thumbprint string
	PublicKey  jose.JSONWebKey
}

// DPoPVerifier checks DPoP proofs for a resource or token endpoint. Policy and
// Clock are required; Replay is required to refuse reused proofs.
type DPoPVerifier struct {
	Policy DPoPProofPolicy
	Nonce  DPoPNoncePolicy
	Clock  Clock
	Replay DPoPReplayStore
}

// Verify checks the signature, proof target, time window and optional access
// token hash/key binding before atomically spending the proof's unique ID.
// target is the deployment's trusted public URL.
func (v DPoPVerifier) Verify(ctx context.Context, proof, method, target, access, boundThumbprint string) (string, error) {
	verified, err := v.VerifyProof(ctx, proof, DPoPProofTarget{Method: method, URL: target, AccessToken: access, BoundThumbprint: boundThumbprint})
	if err != nil {
		return "", err
	}
	return verified.Thumbprint, nil
}

// VerifyProof returns both the public key and the key thumbprint only after
// signature, bindings, nonce, time, and atomic replay checks succeed.
func (v DPoPVerifier) VerifyProof(ctx context.Context, proof string, target DPoPProofTarget) (*DPoPProof, error) {
	if v.Clock == nil || v.Replay == nil {
		return nil, errors.New("DPoP verifier needs a clock and replay store")
	}
	age, future, err := v.Policy.window()
	if err != nil {
		return nil, err
	}
	if target.Method == "" || v.Policy.NonceRequired != nil && v.Nonce == nil {
		return nil, errors.New("invalid DPoP target or missing nonce provider")
	}
	invalid, _ := NewError(ErrorOptions{Code: "invalid_dpop_proof"})
	uri, err := proofURI(target.URL)
	if err != nil {
		return nil, err
	}
	h, _, ok := strings.Cut(proof, ".")
	if !ok || len(proof) > 8*1024 || strings.Count(proof, ".") != 2 {
		return nil, invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(h)
	if err != nil {
		return nil, invalid
	}
	header, err := readMembers(raw)
	if err != nil || memberString(header, "typ") != "dpop+jwt" || memberString(header, "alg") != "ES256" || header["crit"] != nil || header["b64"] != nil {
		return nil, invalid
	}
	members, err := readMembers(header["jwk"])
	if err != nil || memberString(members, "kty") != "EC" || memberString(members, "crv") != "P-256" {
		return nil, invalid
	}
	for _, name := range []string{"d", "p", "q", "dp", "dq", "qi", "k", "oth"} {
		if members[name] != nil {
			return nil, invalid
		}
	}
	var key jose.JSONWebKey
	if err = json.Unmarshal(header["jwk"], &key); err != nil || !matchesJWK(&key, "ES256") {
		return nil, invalid
	}
	obj, err := jose.ParseSignedCompact(proof, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || !canonicalCompactJWS(proof) {
		return nil, invalid
	}
	payload, err := obj.Verify(key.Key)
	if err != nil {
		return nil, invalid
	}
	data, err := readMembers(payload)
	if err != nil {
		return nil, invalid
	}
	signedURI, err := proofURI(memberString(data, "htu"))
	if err != nil || signedURI != uri || memberString(data, "htm") != target.Method {
		return nil, invalid
	}
	id := memberString(data, "jti")
	issued, ok := numericDate(data["iat"])
	now := v.Clock()
	if id == "" || textlen.UTF16(id) > maxProofIDLength || !ok || issued.Before(now.Add(-age)) || issued.After(now.Add(future)) {
		return nil, invalid
	}
	if target.AccessToken != "" && memberString(data, "ath") != tokenHash(target.AccessToken) {
		return nil, invalid
	}
	requireNonce := v.Nonce != nil
	if v.Policy.NonceRequired != nil {
		requireNonce, err = v.Policy.NonceRequired(ctx, target.Client)
		if err != nil {
			return nil, err
		}
	}
	if requireNonce {
		accepted, challenge, err := v.Nonce(ctx, memberString(data, "nonce"))
		if err != nil {
			return nil, err
		}
		if !accepted {
			if challenge == "" || strings.ContainsAny(challenge, "\r\n") {
				return nil, errors.New("invalid nonce challenge from policy")
			}
			e, _ := NewError(ErrorOptions{Code: "use_dpop_nonce", Headers: http.Header{"Dpop-Nonce": {challenge}}})
			return nil, e
		}
	}
	hash, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, invalid
	}
	jkt := base64.RawURLEncoding.EncodeToString(hash)
	if target.BoundThumbprint != "" && jkt != target.BoundThumbprint {
		return nil, invalid
	}
	spent, err := v.Replay.Spend(ctx, jkt+":"+id, issued.Add(age).Add(60*time.Second))
	if err != nil {
		return nil, err
	}
	if !spent {
		return nil, invalid
	}
	return &DPoPProof{Thumbprint: jkt, PublicKey: jose.JSONWebKey{Key: key.Key}}, nil
}

// maxProofIDLength counts UTF-16 code units (spec/text.yaml length-units).
const maxProofIDLength = 256
