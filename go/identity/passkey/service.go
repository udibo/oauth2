package passkey

import (
	"bytes"
	"github.com/udibo/oauth2/go/identity"
	"io"
	"strconv"

	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

var (
	// ErrInvalid reports a malformed or failed response.
	ErrInvalid = errors.New("invalid passkey response")
	// ErrExpired reports an unknown, expired or already used ceremony.
	ErrExpired = errors.New("unknown, expired or spent ceremony")
	// ErrLimit reports that the user already has the maximum number of
	// passkeys. It is an [identity.AccountError] with code
	// passkey_limit_reached, so the identity handler answers 409.
	ErrLimit error = &identity.AccountError{Code: "passkey_limit_reached", Message: "passkey limit reached"}
	// ErrNotRegistered reports a sign-in started for a user who has no passkey
	// for this relying party. It is an [identity.AccountError] with code
	// passkey_not_registered.
	ErrNotRegistered error = &identity.AccountError{Code: "passkey_not_registered", Message: "the user has no passkey for this relying party"}
	// ErrReplay reports a credential that changed while it was being verified.
	ErrReplay = errors.New("passkey changed during verification")
	// ErrDuplicate reports a credential ID that is already registered.
	ErrDuplicate = fmt.Errorf("%w: credential already registered", ErrInvalid)
	// ErrUnknown reports an assertion from a credential this relying party does
	// not know.
	ErrUnknown = fmt.Errorf("%w: credential is unknown to the relying party", ErrInvalid)
	// ErrSignCount reports a signature counter that did not advance, a sign of
	// a cloned authenticator.
	ErrSignCount = fmt.Errorf("%w: authenticator counter did not advance", ErrReplay)
)

// Algorithm is a COSE algorithm identifier for WebAuthn registration.
type Algorithm int

const (
	// EdDSA is Ed25519.
	EdDSA Algorithm = -8
	// ES256 is ECDSA with P-256 and SHA-256.
	ES256 Algorithm = -7
	// RS256 is RSASSA-PKCS1-v1_5 with SHA-256.
	RS256 Algorithm = -257
	// MLDSA44 is ML-DSA-44.
	MLDSA44 Algorithm = -48
	// MLDSA65 is ML-DSA-65.
	MLDSA65 Algorithm = -49
	// MLDSA87 is ML-DSA-87.
	MLDSA87 Algorithm = -50
	// AMR denotes proof of possession in an OIDC authentication methods claim.
	AMR = "pop"
)

// DefaultAlgorithms returns the registration preferences in wire order.
func DefaultAlgorithms() []Algorithm { return []Algorithm{EdDSA, ES256, RS256} }

// UserVerification controls whether the authenticator must verify its user.
type UserVerification string

const (
	// VerificationPreferred asks the authenticator to verify its user when it
	// can.
	VerificationPreferred UserVerification = "preferred"
	// VerificationRequired refuses a ceremony without user verification.
	VerificationRequired UserVerification = "required"
)

// Options configures New. RPID, Name, Origins, Store, Challenges and Clock are
// required.
type Options struct {
	UserVerification UserVerification
	// TopOrigins lists serialized origins permitted to embed a ceremony.
	// The ceremony origin must still match Origins. Empty permits only same-origin use.
	TopOrigins []string
	// Limiter applies to bound users and to caller-selected anonymous buckets.
	Limiter identity.AttemptLimiter
	LogOnly bool
	OnEvent func(context.Context, Event)
	// Algorithms selects the allowed registration keys, in preference order.
	// Existing credentials remain usable on toolchains able to verify them.
	Algorithms []Algorithm
	RPID, Name string
	// Origins lists the serialized origins a ceremony may come from, each on
	// the RP ID or a subdomain of it.
	Origins []string
	// RelatedOrigins lists serialized origins on other domains that use the
	// RP ID through WebAuthn related origin requests. A browser allows them
	// only when https://{RPID}/.well-known/webauthn lists them. Empty by default.
	RelatedOrigins []string
	Store          Store
	Challenges     ChallengeStore
	Clock          func() time.Time
	TTL            time.Duration
	Limit          int
}

// Service registers passkeys and verifies passkey sign-ins. Create one with
// New.
type Service struct {
	opts    Options
	decoder cbor.DecMode
	origins []string
}

// webOrigin reports whether raw is a serialized https origin, or plain http
// on localhost or a subdomain of it, the hosts WebAuthn treats as a secure
// context without TLS.
func webOrigin(raw string, u *url.URL) bool {
	host := u.Hostname()
	return serializedTopOrigin(raw) && (u.Scheme == "https" || host == "localhost" || strings.HasSuffix(host, ".localhost"))
}

// New checks o and applies its defaults.
func New(o Options) (*Service, error) {
	if o.RPID == "" || o.Name == "" || o.Store == nil || o.Challenges == nil || o.Clock == nil || len(o.Origins) == 0 {
		return nil, errors.New("missing passkey relying party, origin, store or clock")
	}
	for _, raw := range o.Origins {
		u, err := url.Parse(raw)
		if err != nil || !webOrigin(raw, u) || (!strings.EqualFold(u.Hostname(), o.RPID) && !strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(o.RPID))) {
			return nil, errors.New("invalid relying party web origin")
		}
	}
	o.Origins = slices.Clone(o.Origins)
	o.RelatedOrigins = slices.Clone(o.RelatedOrigins)
	for _, raw := range o.RelatedOrigins {
		u, err := url.Parse(raw)
		if err != nil || !webOrigin(raw, u) {
			return nil, errors.New("invalid relying party related origin")
		}
	}
	if o.UserVerification == "" {
		o.UserVerification = VerificationPreferred
	}
	if o.UserVerification != VerificationPreferred && o.UserVerification != VerificationRequired {
		return nil, errors.New("invalid passkey user verification policy")
	}
	o.TopOrigins = slices.Clone(o.TopOrigins)
	for _, origin := range o.TopOrigins {
		if !serializedTopOrigin(origin) {
			return nil, errors.New("invalid passkey top origin")
		}
	}
	if o.Algorithms == nil {
		o.Algorithms = DefaultAlgorithms()
	} else {
		o.Algorithms = slices.Clone(o.Algorithms)
	}
	if len(o.Algorithms) == 0 {
		return nil, errors.New("missing registration algorithms")
	}
	for i, alg := range o.Algorithms {
		if slices.Contains(o.Algorithms[:i], alg) {
			return nil, errors.New("duplicate registration algorithm")
		}
		switch alg {
		case EdDSA, ES256, RS256:
		case MLDSA44, MLDSA65, MLDSA87:
			if !supportsMLDSA {
				return nil, errors.New("ML-DSA passkeys require Go 1.27 or later")
			}
		default:
			return nil, errors.New("unsupported registration algorithm")
		}
	}
	if o.TTL == 0 {
		o.TTL = 5 * time.Minute
	}
	if o.Limit == 0 {
		o.Limit = 25
	}
	if o.TTL < time.Millisecond || o.Limit < 1 {
		return nil, errors.New("invalid ceremony TTL or credential limit")
	}
	dec, err := (cbor.DecOptions{DupMapKey: cbor.DupMapKeyEnforcedAPF, IndefLength: cbor.IndefLengthForbidden, TagsMd: cbor.TagsForbidden, MaxNestedLevels: 16, MaxArrayElements: 1024, MaxMapPairs: 1024}).DecMode()
	if err != nil {
		return nil, err
	}
	return &Service{o, dec, slices.Concat(o.Origins, o.RelatedOrigins)}, nil
}

// Ceremony is a started registration or authentication: send ID and Options to
// the browser's WebAuthn call.
type Ceremony struct {
	ID      string         `json:"ceremonyId"`
	Options map[string]any `json:"options"`
}

// User identifies the account a passkey is registered to. ID is at most 64
// bytes.
type User struct{ ID, Name, DisplayName string }

func randomID() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}
func (s *Service) start(ctx context.Context, session, user, kind string, opts map[string]any) (*Ceremony, error) {
	if session == "" {
		return nil, errors.New("missing host session binding")
	}
	id, value := randomID(), randomID()
	opts["challenge"] = value
	opts["timeout"] = s.opts.TTL.Milliseconds()
	err := s.opts.Challenges.Put(ctx, id, Challenge{Value: value, Kind: kind, RPID: s.opts.RPID, UserID: user, Session: session, ExpiresAt: s.opts.Clock().Add(s.opts.TTL)})
	if err != nil {
		return nil, err
	}
	return &Ceremony{id, opts}, nil
}
func (s *Service) descriptors(list []Credential) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, c := range list {
		if c.RPID == s.opts.RPID {
			item := map[string]any{"type": "public-key", "id": c.ID}
			if len(c.Transports) > 0 {
				item["transports"] = c.Transports
			}
			out = append(out, item)
		}
	}
	return out
}

// BeginRegistration starts adding a passkey for u in the browser session,
// excluding the user's existing passkeys. It returns ErrLimit when the user has
// the maximum.
func (s *Service) BeginRegistration(ctx context.Context, session string, u User) (*Ceremony, error) {
	if !utf8.ValidString(u.ID) || u.ID == "" || len(u.ID) > 64 || u.Name == "" {
		return nil, errors.New("invalid passkey user identity")
	}
	list, err := s.opts.Store.List(ctx, u.ID, "")
	if err != nil {
		return nil, err
	}
	if len(list) >= s.opts.Limit {
		return nil, ErrLimit
	}
	if u.DisplayName == "" {
		u.DisplayName = u.Name
	}
	params := []map[string]any{}
	for _, alg := range s.opts.Algorithms {
		params = append(params, map[string]any{"type": "public-key", "alg": int(alg)})
	}
	return s.start(ctx, session, u.ID, "registration", map[string]any{
		"rp": map[string]string{"id": s.opts.RPID, "name": s.opts.Name}, "user": map[string]string{"id": base64.RawURLEncoding.EncodeToString([]byte(u.ID)), "name": u.Name, "displayName": u.DisplayName},
		"pubKeyCredParams": params, "attestation": "none", "authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true, "userVerification": string(s.opts.UserVerification)}, "excludeCredentials": s.descriptors(list),
	})
}

// BeginAuthentication starts a sign-in. With an empty user it allows any
// discoverable passkey for this relying party; with a user who has no passkey
// for it, it returns ErrNotRegistered.
func (s *Service) BeginAuthentication(ctx context.Context, session, user string) (*Ceremony, error) {
	opts := map[string]any{"rpId": s.opts.RPID, "userVerification": string(s.opts.UserVerification)}
	if user != "" {
		list, err := s.opts.Store.List(ctx, user, s.opts.RPID)
		if err != nil {
			return nil, err
		}
		allow := s.descriptors(list)
		if len(allow) == 0 {
			return nil, ErrNotRegistered
		}
		opts["allowCredentials"] = allow
	}
	return s.start(ctx, session, user, "authentication", opts)
}
func (s *Service) take(ctx context.Context, id, session, user, kind string) (*Challenge, error) {
	c, err := s.opts.Challenges.Take(ctx, id)
	if err != nil {
		return nil, err
	}
	if c == nil || s.opts.Clock().UnixMilli() >= c.ExpiresAt.UnixMilli() {
		return nil, ErrExpired
	}
	if c.Value == "" || c.Kind != kind || c.RPID != s.opts.RPID || session == "" || session != c.Session || user != c.UserID {
		return nil, ErrInvalid
	}
	return c, nil
}
func credentialAlgorithm(raw []byte) Algorithm {
	key, err := webauthncose.ParsePublicKey(raw)
	if err != nil {
		return 0
	}
	switch k := key.(type) {
	case webauthncose.OKPPublicKeyData:
		if k.Algorithm == int64(EdDSA) && k.Curve == 6 {
			return EdDSA
		}
	case webauthncose.EC2PublicKeyData:
		if k.Algorithm == int64(ES256) && k.Curve == 1 {
			return ES256
		}
	case webauthncose.RSAPublicKeyData:
		bits := new(big.Int).SetBytes(k.Modulus).BitLen()
		if k.Algorithm == int64(RS256) && bits >= 2048 && bits <= 8192 {
			return RS256
		}
	default:
		return mlDSAAlgorithm(key)
	}
	return 0
}

// RegistrationResponse is the browser's JSON reply to
// navigator.credentials.create.
type RegistrationResponse struct {
	ID       string `json:"id"`
	RawID    string `json:"rawId"`
	Type     string `json:"type"`
	Response struct {
		ClientData  string   `json:"clientDataJSON"`
		Attestation string   `json:"attestationObject"`
		Transports  []string `json:"transports"`
	} `json:"response"`
}

// Verification is a successful ceremony's user and credential.
type Verification struct {
	UserID, CredentialID string
	UserVerified         bool
	Credential           Credential `json:"-"`
}

// FinishRegistration consumes the ceremony before validating the reply. An
// attestation statement is checked for a well-formed map and ignored.
func (s *Service) FinishRegistration(ctx context.Context, ceremony, session, user, name string, reply RegistrationResponse) (*Verification, error) {
	result, err := s.finishRegistration(ctx, ceremony, session, user, name, reply)
	s.report(ctx, "registration", user, reply.ID, result, err)
	return result, err
}

func (s *Service) finishRegistration(ctx context.Context, ceremony, session, user, name string, reply RegistrationResponse) (*Verification, error) {
	c, err := s.take(ctx, ceremony, session, user, "registration")
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.Strict()
	if reply.Type != "public-key" || reply.ID == "" || reply.RawID != reply.ID || len(reply.ID) > 1400 || len(reply.Response.ClientData) > 65536 || len(reply.Response.Attestation) > 131072 {
		return nil, ErrInvalid
	}
	raw, err := enc.DecodeString(reply.Response.ClientData)
	if err != nil {
		return nil, ErrInvalid
	}
	var client protocol.CollectedClientData
	if !strictJSON(raw) || json.Unmarshal(raw, &client) != nil || !s.allowedClient(client) || client.Verify(c.Value, protocol.CreateCeremony, s.origins, nil, s.opts.TopOrigins, protocol.TopOriginExplicitVerificationMode, client.CrossOrigin) != nil {
		return nil, ErrInvalid
	}
	raw, err = enc.DecodeString(reply.Response.Attestation)
	if err != nil {
		return nil, ErrInvalid
	}
	var envelope map[string]cbor.RawMessage
	if s.decoder.Unmarshal(raw, &envelope) != nil {
		return nil, ErrInvalid
	}
	var authData []byte
	stmt := envelope["attStmt"]
	if len(stmt) == 0 || stmt[0]>>5 != 5 || len(envelope["fmt"]) == 0 || envelope["fmt"][0]>>5 != 3 || len(envelope["authData"]) == 0 || envelope["authData"][0]>>5 != 2 || s.decoder.Unmarshal(envelope["authData"], &authData) != nil {
		return nil, ErrInvalid
	}
	var data protocol.AuthenticatorData
	rp := sha256.Sum256([]byte(c.RPID))
	if data.Unmarshal(authData) != nil || !data.Flags.HasAttestedCredentialData() || data.Verify(rp[:], nil, s.opts.UserVerification == VerificationRequired, true) != nil || data.Flags.HasBackupState() && !data.Flags.HasBackupEligible() || !slices.Contains(s.opts.Algorithms, credentialAlgorithm(data.AttData.CredentialPublicKey)) {
		return nil, ErrInvalid
	}
	if enc.EncodeToString(data.AttData.CredentialID) != reply.ID {
		return nil, ErrInvalid
	}
	// go-webauthn re-encodes the key, so take the bytes the authenticator sent.
	publicKey, ok := s.sentKey(authData[55+len(data.AttData.CredentialID):])
	if !ok {
		return nil, ErrInvalid
	}
	a := data.AttData.AAGUID
	cred := Credential{ID: reply.ID, RPID: c.RPID, UserID: user, PublicKey: publicKey, Counter: data.Counter, Transports: slices.Clone(reply.Response.Transports), Name: credentialName(name), MultiDevice: data.Flags.HasBackupEligible(), BackedUp: data.Flags.HasBackupState(), AAGUID: fmt.Sprintf("%x-%x-%x-%x-%x", a[:4], a[4:6], a[6:8], a[8:10], a[10:]), CreatedAt: s.opts.Clock()}
	added, err := s.opts.Store.Add(ctx, cred, s.opts.Limit)
	if err != nil {
		return nil, err
	}
	if added == LimitReached {
		return nil, ErrLimit
	}
	if added == Duplicate {
		return nil, ErrDuplicate
	}
	if added != Added {
		return nil, ErrInvalid
	}
	return &Verification{UserID: user, CredentialID: cred.ID, UserVerified: data.Flags.HasUserVerified(), Credential: clone(cred)}, nil
}

// FinishAuthentication verifies the signed WebAuthn assertion against the
// stored key, then conditionally commits its counter before returning a user.
func (s *Service) FinishAuthentication(ctx context.Context, ceremony, session, user string, reply []byte) (*Verification, error) {
	return s.FinishAuthenticationWithKey(ctx, ceremony, session, user, reply, "")
}

// FinishAuthenticationWithKey lets a host give discoverable sign-in attempts
// a trusted anonymous rate-limit bucket. A bound user always takes precedence.
func (s *Service) FinishAuthenticationWithKey(ctx context.Context, ceremony, session, user string, reply []byte, anonymousKey string) (*Verification, error) {
	c, challengeErr := s.take(ctx, ceremony, session, user, "authentication")
	// Take first, so a limited or malformed attempt still spends the challenge.
	key := ""
	if user != "" {
		key = "passkey:verify:" + user
	} else if anonymousKey != "" {
		key = "passkey:verify:anonymous:" + anonymousKey
	}
	id := ""
	if s.opts.OnEvent != nil && len(reply) <= 131072 {
		var header struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(reply, &header) == nil && len(header.ID) <= 1400 {
			id = header.ID
		}
	}
	if key != "" && s.opts.Limiter != nil {
		state, err := s.opts.Limiter.Check(ctx, key)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil || !state.Allowed {
			s.emit(ctx, Event{Type: "passkey.verify.rate_limited", UserID: user, CredentialID: id, RetryAfter: state.RetryAfter, Enforced: !s.opts.LogOnly})
			if !s.opts.LogOnly {
				return nil, &identity.AccountError{Code: "rate_limited", RetryAfter: state.RetryAfter, Cause: err}
			}
		}
	}
	var v *Verification
	// A discoverable sign-in's failure names the passkey's owner once found.
	owner := user
	err := challengeErr
	if err == nil {
		v, err = s.verifyAuthentication(ctx, c, user, reply, &owner)
	}
	if err == nil && key != "" && s.opts.Limiter != nil {
		_ = s.opts.Limiter.Reset(ctx, key)
	}
	s.report(ctx, "verify", owner, id, v, err)
	return v, err
}
func (s *Service) verifyAuthentication(ctx context.Context, c *Challenge, user string, reply []byte, owner *string) (*Verification, error) {
	if len(reply) > 131072 {
		return nil, ErrInvalid
	}
	handle, err := readUserHandle(reply)
	if err != nil {
		return nil, err
	}
	p, err := protocol.ParseCredentialRequestResponseBytes(reply)
	if err != nil {
		return nil, ErrInvalid
	}
	if !strictJSON(p.Raw.AssertionResponse.ClientDataJSON) {
		return nil, ErrInvalid
	}
	id := base64.RawURLEncoding.EncodeToString(p.RawID)
	if id == "" || p.ID != id {
		return nil, ErrInvalid
	}
	cred, err := s.opts.Store.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if cred == nil || cred.RPID != c.RPID {
		return nil, ErrUnknown
	}
	if user == "" {
		*owner = cred.UserID
	}
	if cred.ID != id || cred.UserID == "" || user != "" && cred.UserID != user || !handle.matches(cred.UserID) || credentialAlgorithm(cred.PublicKey) == 0 {
		return nil, ErrInvalid
	}
	data := p.Response.AuthenticatorData
	if data.Flags.HasAttestedCredentialData() || data.Flags.HasBackupEligible() != cred.MultiDevice || data.Flags.HasBackupState() && !cred.MultiDevice {
		return nil, ErrInvalid
	}
	client := p.Response.CollectedClientData
	if !s.allowedClient(client) {
		return nil, ErrInvalid
	}
	if err = p.Verify(c.Value, c.RPID, "", s.origins, nil, s.opts.TopOrigins, protocol.TopOriginExplicitVerificationMode, client.CrossOrigin, s.opts.UserVerification == VerificationRequired, true, cred.PublicKey, protocol.SignaturePolicy{}); err != nil {
		return nil, ErrInvalid
	}
	if (data.Counter != 0 || cred.Counter != 0) && data.Counter <= cred.Counter {
		return nil, ErrSignCount
	}
	usedAt := s.opts.Clock()
	ok, err := s.opts.Store.RecordUse(ctx, id, Use{UserID: cred.UserID, RPID: cred.RPID, PublicKey: cred.PublicKey, Previous: cred.Counter, Counter: data.Counter, BackedUp: data.Flags.HasBackupState(), At: usedAt})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrReplay
	}
	updated := clone(*cred)
	updated.Counter = data.Counter
	updated.BackedUp = data.Flags.HasBackupState()
	updated.LastUsedAt = &usedAt
	return &Verification{UserID: cred.UserID, CredentialID: id, UserVerified: data.Flags.HasUserVerified(), Credential: updated}, nil
}

// strictJSON reports whether raw is one JSON value in which no object names
// a member twice and no string escapes a lone surrogate, so every parser
// reads the same client data.
func strictJSON(raw []byte) bool {
	if !pairedSurrogates(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	var value func() bool
	value = func() bool {
		t, err := d.Token()
		if err != nil {
			return false
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for d.More() {
				k, err := d.Token()
				name, ok := k.(string)
				if err != nil || !ok || seen[name] {
					return false
				}
				seen[name] = true
				if !value() {
					return false
				}
			}
			_, err = d.Token()
			return err == nil
		case json.Delim('['):
			for d.More() {
				if !value() {
					return false
				}
			}
			_, err = d.Token()
			return err == nil
		}
		return true
	}
	if !value() {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

// sentKey returns the COSE key at the start of rest as the authenticator
// encoded it, refusing integers and lengths not in their shortest form.
func (s *Service) sentKey(rest []byte) ([]byte, bool) {
	var key cbor.RawMessage
	after, err := s.decoder.UnmarshalFirst(rest, &key)
	if err != nil {
		return nil, false
	}
	raw := rest[:len(rest)-len(after)]
	end, ok := shortestItem(raw, 0, 0)
	return slices.Clone(raw), ok && end == len(raw)
}

// shortestItem walks the CBOR item at i and returns where it ends, or false
// when a head is not in its shortest form, a length is indefinite, or the
// item is a tag or nested deeper than 16.
func shortestItem(b []byte, i, depth int) (int, bool) {
	if i >= len(b) || depth > 16 {
		return 0, false
	}
	major, info := b[i]>>5, b[i]&31
	i++
	var n uint64
	switch {
	case info < 24:
		n = uint64(info)
	case info <= 27:
		size := 1 << (info - 24)
		if i+size > len(b) {
			return 0, false
		}
		for _, c := range b[i : i+size] {
			n = n<<8 | uint64(c)
		}
		i += size
		if major != 7 && (info == 24 && n < 24 || info > 24 && n < 1<<(8*(size/2))) {
			return 0, false
		}
	default:
		return 0, false
	}
	switch major {
	case 0, 1, 7:
		return i, true
	case 2, 3:
		if n > uint64(len(b)-i) {
			return 0, false
		}
		return i + int(n), true
	case 4, 5:
		if major == 5 {
			n *= 2
		}
		for ; n > 0; n-- {
			var ok bool
			if i, ok = shortestItem(b, i, depth+1); !ok {
				return 0, false
			}
		}
		return i, true
	}
	return 0, false
}

// pairedSurrogates reports whether every \\u escape of a UTF-16 surrogate in
// raw's strings is a high surrogate followed by a low one.
func pairedSurrogates(raw []byte) bool {
	inString, wantLow := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if !inString {
			inString = c == '"'
			continue
		}
		low := false
		switch {
		case c == '"':
			inString = false
		case c == '\\' && i+1 < len(raw) && raw[i+1] == 'u':
			if i+6 > len(raw) {
				return false
			}
			code, err := strconv.ParseUint(string(raw[i+2:i+6]), 16, 16)
			if err != nil {
				return false
			}
			i += 5
			switch {
			case code >= 0xd800 && code < 0xdc00:
				if wantLow {
					return false
				}
				wantLow = true
				continue
			case code >= 0xdc00 && code < 0xe000:
				if !wantLow {
					return false
				}
				low = true
			}
		case c == '\\':
			i++
		}
		if wantLow && !low {
			return false
		}
		wantLow = false
	}
	return !wantLow
}
