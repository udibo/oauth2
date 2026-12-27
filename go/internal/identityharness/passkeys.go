package identityharness

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/udibo/oauth2/go/identity"
	"github.com/udibo/oauth2/go/identity/passkey"
)

// harnessSession is the one browser session every Go ceremony is bound to;
// the other languages bind nothing, so scenarios see the same behaviour.
const harnessSession = "harness"

type passkeysConfig struct {
	RPID               string   `json:"rp_id"`
	RPName             string   `json:"rp_name"`
	Origins            []string `json:"origins"`
	TopOrigins         []string `json:"top_origins"`
	RelatedOrigins     []string `json:"related_origins"`
	UserVerification   string   `json:"user_verification"`
	MaxPasskeysPerUser int      `json:"max_passkeys_per_user"`
	ChallengeTTLMS     int64    `json:"challenge_ttl_ms"`
	Algorithms         []string `json:"algorithms"`
	RateLimit          *limit   `json:"rate_limit"`
	LogOnly            bool     `json:"log_only"`
}

var passkeyAlgorithms = map[string]passkey.Algorithm{
	"EdDSA": passkey.EdDSA, "ES256": passkey.ES256, "RS256": passkey.RS256,
	"ML-DSA-44": passkey.MLDSA44, "ML-DSA-65": passkey.MLDSA65, "ML-DSA-87": passkey.MLDSA87,
}

func (h *Handler) buildPasskeys(st *state, c *passkeysConfig, limiter func(*limit) *identity.DefaultRateLimiter) (*passkey.Service, error) {
	credentials, err := passkey.NewMemoryStore(h.now)
	if err != nil {
		return nil, err
	}
	challenges, err := passkey.NewMemoryStore(h.now)
	if err != nil {
		return nil, err
	}
	o := passkey.Options{
		RPID:             c.RPID,
		Name:             c.RPName,
		Origins:          c.Origins,
		TopOrigins:       c.TopOrigins,
		RelatedOrigins:   c.RelatedOrigins,
		UserVerification: passkey.UserVerification(c.UserVerification),
		Limit:            c.MaxPasskeysPerUser,
		TTL:              time.Duration(c.ChallengeTTLMS) * time.Millisecond,
		LogOnly:          c.LogOnly,
		Store:            &passkeyStore{MemoryStore: credentials, st: st},
		Challenges:       &challengeStore{inner: challenges, st: st},
		Clock:            h.now,
		OnEvent:          func(_ context.Context, e passkey.Event) { h.emit(passkeyEvent(e)) },
	}
	for _, name := range c.Algorithms {
		alg, ok := passkeyAlgorithms[name]
		if !ok {
			return nil, errors.New("unknown passkey algorithm " + name)
		}
		o.Algorithms = append(o.Algorithms, alg)
	}
	if c.Algorithms != nil && len(o.Algorithms) == 0 {
		o.Algorithms = []passkey.Algorithm{}
	}
	if l := limiter(c.RateLimit); l != nil {
		o.Limiter = l
	}
	return passkey.New(o)
}

// passkeyEvent serialises a passkey event with the canonical field names,
// leaving out the fields its type does not carry.
func passkeyEvent(e passkey.Event) map[string]any {
	out := map[string]any{"type": e.Type}
	set := func(key, value string) {
		if value != "" {
			out[key] = value
		}
	}
	set("user_id", e.UserID)
	set("credential_id", e.CredentialID)
	set("reason", e.Reason)
	switch e.Type {
	case "passkey.registered":
		out["multi_device"] = e.MultiDevice
	case "passkey.verify.succeeded":
		out["user_verified"] = e.UserVerified
	case "passkey.verify.rate_limited":
		out["retry_after_ms"] = e.RetryAfter.Milliseconds()
		out["enforced"] = e.Enforced
	}
	return out
}

type passkeyStore struct {
	*passkey.MemoryStore
	st *state
}

func (s *passkeyStore) List(ctx context.Context, user, rp string) ([]passkey.Credential, error) {
	if _, err := s.st.hit(ctx, "passkey_store.list"); err != nil {
		return nil, err
	}
	return s.MemoryStore.List(ctx, user, rp)
}

func (s *passkeyStore) Find(ctx context.Context, id string) (*passkey.Credential, error) {
	if _, err := s.st.hit(ctx, "passkey_store.find"); err != nil {
		return nil, err
	}
	return s.MemoryStore.Find(ctx, id)
}

func (s *passkeyStore) Add(ctx context.Context, c passkey.Credential, limit int) (passkey.AddResult, error) {
	if _, err := s.st.hit(ctx, "passkey_store.add"); err != nil {
		return 0, err
	}
	return s.MemoryStore.Add(ctx, c, limit)
}

func (s *passkeyStore) RecordUse(ctx context.Context, id string, use passkey.Use) (bool, error) {
	if _, err := s.st.hit(ctx, "passkey_store.record_use"); err != nil {
		return false, err
	}
	return s.MemoryStore.RecordUse(ctx, id, use)
}

func (s *passkeyStore) Rename(ctx context.Context, user, id, name string) (bool, error) {
	if _, err := s.st.hit(ctx, "passkey_store.rename"); err != nil {
		return false, err
	}
	return s.MemoryStore.Rename(ctx, user, id, name)
}

func (s *passkeyStore) Remove(ctx context.Context, user, id string) (bool, error) {
	if _, err := s.st.hit(ctx, "passkey_store.remove"); err != nil {
		return false, err
	}
	return s.MemoryStore.Remove(ctx, user, id)
}

type challengeStore struct {
	inner passkey.ChallengeStore
	st    *state
}

func (s *challengeStore) Put(ctx context.Context, id string, c passkey.Challenge) error {
	if _, err := s.st.hit(ctx, "challenge_store.put"); err != nil {
		return err
	}
	return s.inner.Put(ctx, id, c)
}

func (s *challengeStore) Take(ctx context.Context, id string) (*passkey.Challenge, error) {
	if _, err := s.st.hit(ctx, "challenge_store.take"); err != nil {
		return nil, err
	}
	return s.inner.Take(ctx, id)
}

func (st *state) passkeyService() (*passkey.Service, error) {
	if st.passkeys == nil {
		return nil, &badArgs{"configure passkeys first"}
	}
	return st.passkeys, nil
}

func passkeyJSON(c passkey.Credential) map[string]any {
	var lastUsed any
	if c.LastUsedAt != nil {
		lastUsed = c.LastUsedAt.UnixMilli()
	}
	transports := c.Transports
	if transports == nil {
		transports = []string{}
	}
	return map[string]any{
		"credential_id": c.ID, "user_id": c.UserID, "rp_id": c.RPID,
		"sign_count": c.Counter, "transports": transports, "aaguid": c.AAGUID,
		"multi_device": c.MultiDevice, "backed_up": c.BackedUp, "name": c.Name,
		"created_at_ms": c.CreatedAt.UnixMilli(), "last_used_at_ms": lastUsed,
	}
}

// refusal names the reason a sentinel error carries, as the library's events
// do; any other error is not a refusal.
func refusal(err error) (string, bool) {
	switch {
	case errors.Is(err, passkey.ErrExpired):
		return "expired_challenge", true
	case errors.Is(err, passkey.ErrDuplicate):
		return "duplicate", true
	case errors.Is(err, passkey.ErrUnknown):
		return "unknown_passkey", true
	case errors.Is(err, passkey.ErrSignCount):
		return "sign_count", true
	case errors.Is(err, passkey.ErrReplay):
		return "replayed", true
	case errors.Is(err, passkey.ErrInvalid):
		return "invalid", true
	}
	return "", false
}

func nullableName(name *string) string {
	if name == nil {
		return ""
	}
	return *name
}

var passkeyOps = map[string]opFunc{
	"passkeys.start_registration": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			UserID      string  `json:"user_id"`
			Name        string  `json:"name"`
			DisplayName *string `json:"display_name"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		c, err := s.BeginRegistration(ctx, harnessSession, passkey.User{ID: a.UserID, Name: a.Name, DisplayName: nullableName(a.DisplayName)})
		if err != nil {
			return nil, err
		}
		return map[string]any{"ceremony_id": c.ID, "options": c.Options}, nil
	},
	"passkeys.finish_registration": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			CeremonyID string          `json:"ceremony_id"`
			UserID     string          `json:"user_id"`
			Response   json.RawMessage `json:"response"`
			Name       *string         `json:"name"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		var reply passkey.RegistrationResponse
		if err := json.Unmarshal(a.Response, &reply); err != nil {
			return nil, &badArgs{"response is not a registration response: " + err.Error()}
		}
		v, err := s.FinishRegistration(ctx, a.CeremonyID, harnessSession, a.UserID, nullableName(a.Name), reply)
		if err != nil {
			if reason, ok := refusal(err); ok {
				return map[string]any{"status": "refused", "reason": reason}, nil
			}
			return nil, err
		}
		return map[string]any{"status": "registered", "passkey": passkeyJSON(v.Credential), "user_verified": v.UserVerified}, nil
	},
	"passkeys.start_authentication": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			UserID *string `json:"user_id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		c, err := s.BeginAuthentication(ctx, harnessSession, nullableName(a.UserID))
		if err != nil {
			return nil, err
		}
		return map[string]any{"ceremony_id": c.ID, "options": c.Options}, nil
	},
	"passkeys.finish_authentication": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			CeremonyID string          `json:"ceremony_id"`
			Response   json.RawMessage `json:"response"`
			UserID     *string         `json:"user_id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		v, err := s.FinishAuthentication(ctx, a.CeremonyID, harnessSession, nullableName(a.UserID), a.Response)
		if err != nil {
			if reason, ok := refusal(err); ok {
				return map[string]any{"status": "refused", "reason": reason}, nil
			}
			return nil, err
		}
		return map[string]any{"status": "verified", "user_id": v.UserID, "passkey": passkeyJSON(v.Credential), "user_verified": v.UserVerified}, nil
	},
	"passkeys.list": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			UserID string `json:"user_id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		list, err := s.List(ctx, a.UserID, st.passkeyRPID)
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(list))
		for _, c := range list {
			out = append(out, passkeyJSON(c))
		}
		return map[string]any{"passkeys": out}, nil
	},
	"passkeys.rename": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			UserID       string `json:"user_id"`
			CredentialID string `json:"credential_id"`
			Name         string `json:"name"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		ok, err := s.Rename(ctx, a.UserID, a.CredentialID, a.Name)
		if err != nil {
			return nil, err
		}
		return map[string]any{"renamed": ok}, nil
	},
	"passkeys.remove": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			UserID       string `json:"user_id"`
			CredentialID string `json:"credential_id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.passkeyService()
		if err != nil {
			return nil, err
		}
		ok, err := s.Remove(ctx, a.UserID, a.CredentialID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"removed": ok}, nil
	},
}

var passkeyOpArgs = map[string][]string{
	"passkeys.start_registration":    {"user_id", "name", "display_name"},
	"passkeys.finish_registration":   {"ceremony_id", "user_id", "response", "name"},
	"passkeys.start_authentication":  {"user_id"},
	"passkeys.finish_authentication": {"ceremony_id", "response", "user_id"},
	"passkeys.list":                  {"user_id"},
	"passkeys.rename":                {"user_id", "credential_id", "name"},
	"passkeys.remove":                {"user_id", "credential_id"},
}

func init() {
	for name, op := range passkeyOps {
		ops[name] = op
		opArgs[name] = passkeyOpArgs[name]
	}
}
