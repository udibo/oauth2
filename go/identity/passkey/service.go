package passkey

import (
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
	ErrInvalid = errors.New("invalid passkey response")
	ErrExpired = errors.New("unknown, expired or spent ceremony")
	ErrLimit   = errors.New("passkey limit reached")
	ErrReplay  = errors.New("passkey changed during verification")
)

type Options struct {
	RPID, Name string
	Origins    []string
	Store      Store
	Challenges ChallengeStore
	Clock      func() time.Time
	TTL        time.Duration
	Limit      int
}
type Service struct {
	opts    Options
	decoder cbor.DecMode
}

func New(o Options) (*Service, error) {
	if o.RPID == "" || o.Name == "" || o.Store == nil || o.Challenges == nil || o.Clock == nil || len(o.Origins) == 0 {
		return nil, errors.New("missing passkey relying party, origin, store or clock")
	}
	for _, raw := range o.Origins {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || raw != "https://"+u.Host || (!strings.EqualFold(u.Hostname(), o.RPID) && !strings.HasSuffix(strings.ToLower(u.Hostname()), "."+strings.ToLower(o.RPID))) {
			return nil, errors.New("invalid relying party web origin")
		}
	}
	o.Origins = slices.Clone(o.Origins)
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
	return &Service{o, dec}, nil
}

type Ceremony struct {
	ID      string         `json:"ceremonyId"`
	Options map[string]any `json:"options"`
}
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
	for _, alg := range []int{-8, -7, -257} {
		params = append(params, map[string]any{"type": "public-key", "alg": alg})
	}
	return s.start(ctx, session, u.ID, "registration", map[string]any{
		"rp": map[string]string{"id": s.opts.RPID, "name": s.opts.Name}, "user": map[string]string{"id": base64.RawURLEncoding.EncodeToString([]byte(u.ID)), "name": u.Name, "displayName": u.DisplayName},
		"pubKeyCredParams": params, "attestation": "none", "authenticatorSelection": map[string]any{"residentKey": "required", "requireResidentKey": true, "userVerification": "preferred"}, "excludeCredentials": s.descriptors(list),
	})
}
func (s *Service) BeginAuthentication(ctx context.Context, session, user string) (*Ceremony, error) {
	opts := map[string]any{"rpId": s.opts.RPID, "userVerification": "preferred"}
	if user != "" {
		list, err := s.opts.Store.List(ctx, user, s.opts.RPID)
		if err != nil {
			return nil, err
		}
		opts["allowCredentials"] = s.descriptors(list)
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
func strongKey(raw []byte) bool {
	key, err := webauthncose.ParsePublicKey(raw)
	if err != nil {
		return false
	}
	switch k := key.(type) {
	case webauthncose.OKPPublicKeyData:
		return k.Algorithm == -8 && k.Curve == 6
	case webauthncose.EC2PublicKeyData:
		return k.Algorithm == -7 && k.Curve == 1
	case webauthncose.RSAPublicKeyData:
		return k.Algorithm == -257 && new(big.Int).SetBytes(k.Modulus).BitLen() >= 2048
	}
	return false
}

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
type Verification struct {
	UserID, CredentialID string
	UserVerified         bool
}

// FinishRegistration consumes the ceremony before validating the reply. An
// attestation statement is checked for a well-formed map and ignored.
func (s *Service) FinishRegistration(ctx context.Context, ceremony, session, user, name string, reply RegistrationResponse) (*Verification, error) {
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
	if json.Unmarshal(raw, &client) != nil || client.Verify(c.Value, protocol.CreateCeremony, s.opts.Origins, nil, nil, protocol.TopOriginExplicitVerificationMode, false) != nil {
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
	var format string
	var authData []byte
	stmt := envelope["attStmt"]
	if len(stmt) == 0 || stmt[0]>>5 != 5 || s.decoder.Unmarshal(envelope["fmt"], &format) != nil || format == "" || s.decoder.Unmarshal(envelope["authData"], &authData) != nil {
		return nil, ErrInvalid
	}
	var data protocol.AuthenticatorData
	rp := sha256.Sum256([]byte(c.RPID))
	if data.Unmarshal(authData) != nil || !data.Flags.HasAttestedCredentialData() || data.Verify(rp[:], nil, false, true) != nil || data.Flags.HasBackupState() && !data.Flags.HasBackupEligible() || !strongKey(data.AttData.CredentialPublicKey) {
		return nil, ErrInvalid
	}
	if enc.EncodeToString(data.AttData.CredentialID) != reply.ID {
		return nil, ErrInvalid
	}
	a := data.AttData.AAGUID
	cred := Credential{ID: reply.ID, RPID: c.RPID, UserID: user, PublicKey: data.AttData.CredentialPublicKey, Counter: data.Counter, Transports: slices.Clone(reply.Response.Transports), Name: credentialName(name), MultiDevice: data.Flags.HasBackupEligible(), BackedUp: data.Flags.HasBackupState(), AAGUID: fmt.Sprintf("%x-%x-%x-%x-%x", a[:4], a[4:6], a[6:8], a[8:10], a[10:]), CreatedAt: s.opts.Clock()}
	added, err := s.opts.Store.Add(ctx, cred, s.opts.Limit)
	if err != nil {
		return nil, err
	}
	if added == LimitReached {
		return nil, ErrLimit
	}
	if added != Added {
		return nil, ErrInvalid
	}
	return &Verification{user, cred.ID, data.Flags.HasUserVerified()}, nil
}

// FinishAuthentication verifies the signed WebAuthn assertion against the
// stored key, then conditionally commits its counter before returning a user.
func (s *Service) FinishAuthentication(ctx context.Context, ceremony, session, user string, reply []byte) (*Verification, error) {
	c, err := s.take(ctx, ceremony, session, user, "authentication")
	if err != nil {
		return nil, err
	}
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
	id := base64.RawURLEncoding.EncodeToString(p.RawID)
	if id == "" || p.ID != id {
		return nil, ErrInvalid
	}
	cred, err := s.opts.Store.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if cred == nil || cred.ID != id || cred.UserID == "" || cred.RPID != c.RPID || user != "" && cred.UserID != user || !handle.matches(cred.UserID) || !strongKey(cred.PublicKey) {
		return nil, ErrInvalid
	}
	data := p.Response.AuthenticatorData
	if data.Flags.HasAttestedCredentialData() || data.Flags.HasBackupEligible() != cred.MultiDevice || data.Flags.HasBackupState() && !cred.MultiDevice {
		return nil, ErrInvalid
	}
	if err = p.Verify(c.Value, c.RPID, "", s.opts.Origins, nil, nil, protocol.TopOriginExplicitVerificationMode, false, false, true, cred.PublicKey, protocol.SignaturePolicy{}); err != nil {
		return nil, ErrInvalid
	}
	if (data.Counter != 0 || cred.Counter != 0) && data.Counter <= cred.Counter {
		return nil, ErrReplay
	}
	ok, err := s.opts.Store.RecordUse(ctx, id, Use{UserID: cred.UserID, RPID: cred.RPID, PublicKey: cred.PublicKey, Previous: cred.Counter, Counter: data.Counter, BackedUp: data.Flags.HasBackupState(), At: s.opts.Clock()})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrReplay
	}
	return &Verification{cred.UserID, id, data.Flags.HasUserVerified()}, nil
}
