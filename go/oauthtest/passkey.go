package oauthtest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/fxamacker/cbor/v2"
	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/identity/passkey"
)

// PasskeyAuthenticatorOptions describes an in-process authenticator for
// application tests. By default it registers synced ES256 credentials with
// user verification and a zero signature counter.
type PasskeyAuthenticatorOptions struct {
	Origin               string
	Algorithms           []passkey.Algorithm
	UserVerified, Synced *bool
	CountSignatures      bool
}
type TestCredential struct {
	ID, RPID, UserHandle string
	Algorithm            passkey.Algorithm
	Count                uint32
}
type authenticatorKey struct {
	TestCredential
	signer crypto.Signer
}
type PasskeyAuthenticator struct {
	origin, host            string
	algorithms              []passkey.Algorithm
	verified, synced, count bool
	mu                      sync.Mutex
	keys                    []authenticatorKey
}

var web64 = base64.RawURLEncoding

func NewPasskeyAuthenticator(o PasskeyAuthenticatorOptions) (*PasskeyAuthenticator, error) {
	u, err := url.Parse(o.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || o.Origin != u.Scheme+"://"+u.Host {
		return nil, errors.New("test authenticator requires an HTTPS origin")
	}
	algs := slices.Clone(o.Algorithms)
	if algs == nil {
		algs = []passkey.Algorithm{passkey.ES256}
	}
	if len(algs) == 0 {
		return nil, errors.New("no test credential algorithms")
	}
	for _, alg := range algs {
		if alg != passkey.ES256 && alg != passkey.EdDSA && !supportedTestML(alg) {
			return nil, errors.New("unsupported test credential algorithm")
		}
	}
	return &PasskeyAuthenticator{origin: o.Origin, host: u.Hostname(), algorithms: algs, verified: o.UserVerified == nil || *o.UserVerified, synced: o.Synced == nil || *o.Synced, count: o.CountSignatures}, nil
}

func (a *PasskeyAuthenticator) Credentials() []TestCredential {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]TestCredential, len(a.keys))
	for i, k := range a.keys {
		out[i] = k.TestCredential
	}
	return out
}

type descriptor struct{ Type, ID string }
type ceremonyOptions struct {
	Challenge        string
	RP               struct{ ID string }
	RPID             string
	User             struct{ ID string }
	PubKeyCredParams []struct {
		Type string
		Alg  passkey.Algorithm
	}
	ExcludeCredentials, AllowCredentials []descriptor
}

func (a *PasskeyAuthenticator) options(c *passkey.Ceremony, register bool) (ceremonyOptions, string, error) {
	var o ceremonyOptions
	if c == nil {
		return o, "", errors.New("missing ceremony")
	}
	raw, err := json.Marshal(c.Options)
	if err != nil {
		return o, "", err
	}
	if err = json.Unmarshal(raw, &o); err != nil {
		return o, "", err
	}
	rp := o.RPID
	if register {
		rp = o.RP.ID
	}
	if rp == "" || rp != a.host && (!strings.HasSuffix(a.host, "."+rp) || oauth2.IsPublicSuffix(rp)) || o.Challenge == "" {
		return o, "", errors.New("invalid challenge or relying party")
	}
	return o, rp, nil
}
func listed(ds []descriptor, id string) bool {
	return slices.ContainsFunc(ds, func(d descriptor) bool { return d.Type == "public-key" && d.ID == id })
}

func (a *PasskeyAuthenticator) data(rp string, count uint32, register bool) []byte {
	h := sha256.Sum256([]byte(rp))
	flags := byte(1)
	if a.verified {
		flags |= 4
	}
	if a.synced {
		flags |= 24
	}
	if register {
		flags |= 64
	}
	return binary.BigEndian.AppendUint32(append(h[:], flags), count)
}
func (a *PasskeyAuthenticator) clientData(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]string{"type": kind, "origin": a.origin, "challenge": challenge})
	return b
}
func authenticatorSigner(alg passkey.Algorithm) (crypto.Signer, []byte, error) {
	var signer crypto.Signer
	var fields map[int]any
	switch alg {
	case passkey.ES256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		// SEC1 uncompressed coordinates have fixed width even with leading zeros.
		pub, err := k.PublicKey.Bytes()
		if err != nil {
			return nil, nil, err
		}
		fields = map[int]any{1: 2, 3: int(alg), -1: 1, -2: pub[1:33], -3: pub[33:]}
		signer = k
	case passkey.EdDSA:
		pub, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		fields = map[int]any{1: 1, 3: int(alg), -1: 6, -2: []byte(pub)}
		signer = k
	default:
		k, pub, err := testMLKey(alg)
		if err != nil {
			return nil, nil, err
		}
		signer = k
		fields = map[int]any{1: 7, 3: int(alg), -1: pub}
	}
	b, err := cbor.Marshal(fields)
	return signer, b, err
}

// Register chooses the relying party's first supported algorithm and creates
// a discoverable credential. The response can go to Service.FinishRegistration.
func (a *PasskeyAuthenticator) Register(ctx context.Context, c *passkey.Ceremony) (passkey.RegistrationResponse, error) {
	var reply passkey.RegistrationResponse
	o, rp, err := a.options(c, true)
	if err != nil {
		return reply, err
	}
	user, err := web64.Strict().DecodeString(o.User.ID)
	if err != nil || len(user) == 0 || len(user) > 64 {
		return reply, errors.New("invalid WebAuthn user handle")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return reply, err
	}
	for _, k := range a.keys {
		if k.RPID == rp && listed(o.ExcludeCredentials, k.ID) {
			return reply, errors.New("credential already registered")
		}
	}
	var alg passkey.Algorithm
	for _, p := range o.PubKeyCredParams {
		if p.Type == "public-key" && slices.Contains(a.algorithms, p.Alg) {
			alg = p.Alg
			break
		}
	}
	if alg == 0 {
		return reply, errors.New("no matching algorithm")
	}
	key, pub, err := authenticatorSigner(alg)
	if err != nil {
		return reply, err
	}
	var id [32]byte
	rand.Read(id[:])
	raw := append(a.data(rp, 0, true), make([]byte, 16)...)
	raw = binary.BigEndian.AppendUint16(raw, uint16(len(id)))
	raw = append(raw, id[:]...)
	raw = append(raw, pub...)
	att, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": raw})
	if err != nil {
		return reply, err
	}
	reply.ID = web64.EncodeToString(id[:])
	reply.RawID = reply.ID
	reply.Type = "public-key"
	reply.Response.Attestation = web64.EncodeToString(att)
	reply.Response.ClientData = web64.EncodeToString(a.clientData("webauthn.create", o.Challenge))
	reply.Response.Transports = []string{"internal"}
	a.keys = append(a.keys, authenticatorKey{TestCredential{ID: reply.ID, RPID: rp, UserHandle: o.User.ID, Algorithm: alg}, key})
	return reply, nil
}

// Authenticate signs a fresh assertion with an allowed credential for this RP.
// An empty id selects the first matching credential.
func (a *PasskeyAuthenticator) Authenticate(ctx context.Context, c *passkey.Ceremony, id string) ([]byte, error) {
	o, rp, err := a.options(c, false)
	if err != nil {
		return nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for i := range a.keys {
		k := &a.keys[i]
		if k.RPID != rp || id != "" && k.ID != id || len(o.AllowCredentials) > 0 && !listed(o.AllowCredentials, k.ID) {
			continue
		}
		count := k.Count
		if a.count {
			if count == math.MaxUint32 {
				return nil, errors.New("test credential counter exhausted")
			}
			count++
		}
		raw := a.data(rp, count, false)
		client := a.clientData("webauthn.get", o.Challenge)
		ch := sha256.Sum256(client)
		message := append(slices.Clone(raw), ch[:]...)
		var opts crypto.SignerOpts = crypto.Hash(0)
		if k.Algorithm == passkey.ES256 {
			h := sha256.Sum256(message)
			message = h[:]
			opts = crypto.SHA256
		}
		sig, err := k.signer.Sign(rand.Reader, message, opts)
		if err != nil {
			return nil, err
		}
		reply, err := json.Marshal(map[string]any{"id": k.ID, "rawId": k.ID, "type": "public-key", "response": map[string]string{"signature": web64.EncodeToString(sig), "authenticatorData": web64.EncodeToString(raw), "clientDataJSON": web64.EncodeToString(client), "userHandle": k.UserHandle}})
		if err != nil {
			return nil, err
		}
		k.Count = count
		return reply, nil
	}
	return nil, errors.New("no matching test credential")
}
