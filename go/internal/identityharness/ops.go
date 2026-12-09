package identityharness

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type opFunc func(context.Context, *state, json.RawMessage) (any, error)

// badArgs is a scenario mistake, not a library outcome: the harness answers
// 400.
type badArgs struct{ msg string }

func (e *badArgs) Error() string { return e.msg }

func args[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	if err := decode(bytesReader(raw), &v); err != nil {
		return v, &badArgs{err.Error()}
	}
	return v, nil
}

// opArgs lists each op's arguments (conformance/identity-ops.yaml, args);
// info lists them.
var opArgs = map[string][]string{
	"users.get":                     {"id"},
	"users.seed":                    {"login", "email"},
	"users.import":                  {"login", "email", "legacy"},
	"sign_up":                       {"login", "email", "password"},
	"sign_in":                       {"identifier", "password"},
	"reset_sign_in_throttle":        {"identifier"},
	"lockout.reserve":               {"user"},
	"lockout.release":               {"user"},
	"lockout.reset":                 {"user"},
	"lockout.status":                {"user"},
	"lockout_store.increment":       {"user", "at_ms"},
	"lockout_store.get":             {"user", "at_ms"},
	"lockout_store.size":            {},
	"rate.check":                    {"key"},
	"rate.reset":                    {"key"},
	"rate_store.increment":          {"key", "window_ms", "at_ms"},
	"rate_store.size":               {},
	"mfa_store.activate":            {"user", "secret", "step"},
	"mfa.start_enrollment":          {"user", "issuer", "account_name"},
	"mfa.confirm_enrollment":        {"user", "code"},
	"mfa.verify":                    {"user", "code", "method"},
	"mfa.regenerate_recovery_codes": {"user"},
	"mfa.disable":                   {"user"},
	"mfa.status":                    {"user"},
	"request_password_reset":        {"email"},
	"reset_password":                {"token", "password"},
	"request_email_verification":    {"user", "email"},
	"verify_email":                  {"token", "session_user"},
	"request_account_unlock":        {"user", "email"},
	"unlock_account":                {"token"},
	"request_sign_in_link":          {"email", "binding"},
	"consume_sign_in_link":          {"token", "nonce", "require_binding"},
	"request_sign_in_code":          {"email"},
	"verify_sign_in_code":           {"email", "code"},
	"external.start":                {"redirect_uri", "scopes", "prompt"},
	"external.finish":               {"params", "transient"},
	"external.alter_transient":      {"transient", "set"},
}

// argProblem names a missing or extra argument, so a scenario mistake is a
// 400, never an answer.
func argProblem(op string, raw json.RawMessage) error {
	given := map[string]json.RawMessage{}
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &given); err != nil {
			return errors.New(op + ": args must be an object")
		}
	}
	wanted := opArgs[op]
	for key := range given {
		if !slices.Contains(wanted, key) {
			return errors.New(op + " takes no argument " + key)
		}
	}
	for _, key := range wanted {
		if _, ok := given[key]; !ok {
			return errors.New(op + " needs argument " + key)
		}
	}
	return nil
}

func ms(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UnixMilli()
}

type userArg struct {
	User string `json:"user"`
}

func lockoutResult(s identity.LockoutStatus, reserve bool) map[string]any {
	out := map[string]any{"failures": s.Failures, "locked": s.Locked, "locked_until_ms": ms(s.LockedUntil)}
	if reserve {
		out["just_locked"] = s.JustLocked
	}
	return out
}

func recordResult(r identity.LockoutRecord) map[string]any {
	return map[string]any{"failures": r.Failures, "locked_until_ms": ms(r.LockedUntil)}
}

// nullable answers an empty ID as null.
func nullable(id string) any {
	if id == "" {
		return nil
	}
	return id
}

var ops = map[string]opFunc{
	"request_password_reset": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Email string `json:"email"`
		}](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.service.RequestPasswordReset(ctx, a.Email)
	},
	"reset_password": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Token    string `json:"token"`
			Password string `json:"password"`
		}](raw)
		if err != nil {
			return nil, err
		}
		id, err := st.service.ResetPassword(ctx, a.Token, a.Password)
		return map[string]any{"user_id": nullable(id)}, err
	},
	"request_email_verification": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User  string `json:"user"`
			Email string `json:"email"`
		}](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.service.RequestEmailVerification(ctx, a.User, a.Email)
	},
	"verify_email": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Token       string  `json:"token"`
			SessionUser *string `json:"session_user"`
		}](raw)
		if err != nil {
			return nil, err
		}
		session := ""
		if a.SessionUser != nil {
			session = *a.SessionUser
		}
		r, err := st.service.VerifyEmail(ctx, a.Token, session)
		if err != nil {
			return nil, err
		}
		if r.Status == identity.VerifyEmailSuccess {
			return map[string]any{"status": string(r.Status), "user_id": r.UserID, "email": r.Email}, nil
		}
		return map[string]any{"status": string(r.Status)}, nil
	},
	"request_account_unlock": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User  string `json:"user"`
			Email string `json:"email"`
		}](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.service.RequestAccountUnlock(ctx, a.User, a.Email)
	},
	"request_sign_in_link": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Email   string  `json:"email"`
			Binding *string `json:"binding"`
		}](raw)
		if err != nil {
			return nil, err
		}
		var o identity.SignInLinkOptions
		if a.Binding != nil {
			o.Binding = *a.Binding
		}
		return map[string]any{}, st.service.RequestSignInLink(ctx, a.Email, o)
	},
	"consume_sign_in_link": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Token          string  `json:"token"`
			Nonce          *string `json:"nonce"`
			RequireBinding *bool   `json:"require_binding"`
		}](raw)
		if err != nil {
			return nil, err
		}
		if a.RequireBinding == nil {
			return nil, &badArgs{"consume_sign_in_link: require_binding must be a boolean"}
		}
		o := identity.ConsumeSignInLinkOptions{RequireBinding: *a.RequireBinding}
		if a.Nonce != nil {
			o.Nonce = *a.Nonce
		}
		r, err := st.service.ConsumeSignInLink(ctx, a.Token, o)
		if err != nil {
			return nil, err
		}
		if r.Status == identity.LinkSuccess {
			return map[string]any{"status": string(r.Status), "user_id": r.UserID, "email": nullable(r.Email)}, nil
		}
		return map[string]any{"status": string(r.Status)}, nil
	},
	"request_sign_in_code": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Email string `json:"email"`
		}](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.service.RequestSignInCode(ctx, a.Email)
	},
	"verify_sign_in_code": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Email string `json:"email"`
			Code  string `json:"code"`
		}](raw)
		if err != nil {
			return nil, err
		}
		id, err := st.service.VerifySignInCode(ctx, a.Email, a.Code)
		if err != nil {
			return nil, err
		}
		if id == "" {
			return map[string]any{"status": "invalid"}, nil
		}
		return map[string]any{"status": "success", "user_id": id}, nil
	},
	"unlock_account": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Token string `json:"token"`
		}](raw)
		if err != nil {
			return nil, err
		}
		r, err := st.service.UnlockAccount(ctx, a.Token)
		if err != nil {
			return nil, err
		}
		if r.Status == identity.LinkSuccess {
			return map[string]any{"status": string(r.Status), "user_id": r.UserID}, nil
		}
		return map[string]any{"status": string(r.Status)}, nil
	},
	"users.get": func(_ context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			ID string `json:"id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		cred, legacy, verified := st.users.peek(a.ID)
		out := map[string]any{"has_credential": cred != nil, "credential_params": nil, "legacy": legacy, "verified": verified}
		if cred != nil && cred.Params != nil {
			out["credential_params"] = map[string]any{"algorithm": cred.Params.Algorithm, "iterations": cred.Params.Iterations}
		}
		return out, nil
	},
	"users.seed": func(_ context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Login string `json:"login"`
			Email string `json:"email"`
		}](raw)
		if err != nil {
			return nil, err
		}
		id, ok := st.users.seed(a.Login, a.Email, nil)
		if !ok {
			return nil, &badArgs{"users.seed: the login or email is taken"}
		}
		return map[string]any{"user_id": id}, nil
	},
	"users.import": func(_ context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Login  string `json:"login"`
			Email  string `json:"email"`
			Legacy string `json:"legacy"`
		}](raw)
		if err != nil {
			return nil, err
		}
		id, ok := st.users.seed(a.Login, a.Email, &a.Legacy)
		if !ok {
			return nil, &badArgs{"users.import: the login or email is taken"}
		}
		return map[string]any{"user_id": id}, nil
	},
	"sign_up": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Login    string `json:"login"`
			Email    string `json:"email"`
			Password string `json:"password"`
		}](raw)
		if err != nil {
			return nil, err
		}
		id, err := st.service.SignUp(ctx, a.Password, profile{Login: a.Login, Email: a.Email})
		if err != nil {
			return nil, err
		}
		return map[string]any{"user_id": id}, nil
	},
	"sign_in": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Identifier string `json:"identifier"`
			Password   string `json:"password"`
		}](raw)
		if err != nil {
			return nil, err
		}
		id, err := st.service.SignIn(ctx, a.Identifier, a.Password)
		if err != nil {
			return nil, err
		}
		if id == "" {
			return map[string]any{"user_id": nil}, nil
		}
		return map[string]any{"user_id": id}, nil
	},
	"reset_sign_in_throttle": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Identifier string `json:"identifier"`
		}](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.service.ResetSignInThrottle(ctx, a.Identifier)
	},
	"lockout.reserve": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.lockout.ReserveAttempt(ctx, a.User)
		if err != nil {
			return nil, err
		}
		return lockoutResult(s, true), nil
	},
	"lockout.release": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.lockout.ReleaseAttempt(ctx, a.User)
	},
	"lockout.reset": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.lockout.Reset(ctx, a.User)
	},
	"lockout.status": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.lockout.Status(ctx, a.User)
		if err != nil {
			return nil, err
		}
		return lockoutResult(s, false), nil
	},
	"lockout_store.increment": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User string `json:"user"`
			AtMS int64  `json:"at_ms"`
		}](raw)
		if err != nil {
			return nil, err
		}
		r, err := st.locks.Increment(ctx, a.User, time.UnixMilli(a.AtMS))
		if err != nil {
			return nil, err
		}
		return recordResult(r), nil
	},
	"lockout_store.get": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User string `json:"user"`
			AtMS int64  `json:"at_ms"`
		}](raw)
		if err != nil {
			return nil, err
		}
		r, ok, err := st.locks.Get(ctx, a.User, time.UnixMilli(a.AtMS))
		if err != nil || !ok {
			return nil, err
		}
		return recordResult(r), nil
	},
	"lockout_store.size": func(_ context.Context, st *state, raw json.RawMessage) (any, error) {
		if _, err := args[struct{}](raw); err != nil {
			return nil, err
		}
		return map[string]any{"size": st.locks.Len()}, nil
	},
	"rate.check": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Key string `json:"key"`
		}](raw)
		if err != nil {
			return nil, err
		}
		r, err := st.limiter.Check(ctx, a.Key)
		if err != nil {
			return nil, err
		}
		return map[string]any{"allowed": r.Allowed, "remaining": r.Remaining, "reset_at_ms": r.ResetAt.UnixMilli(), "retry_after_ms": r.RetryAfter.Milliseconds()}, nil
	},
	"rate.reset": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Key string `json:"key"`
		}](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.limiter.Reset(ctx, a.Key)
	},
	"rate_store.increment": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			Key      string `json:"key"`
			WindowMS int64  `json:"window_ms"`
			AtMS     int64  `json:"at_ms"`
		}](raw)
		if err != nil {
			return nil, err
		}
		b, err := st.rates.Increment(ctx, a.Key, time.Duration(a.WindowMS)*time.Millisecond, time.UnixMilli(a.AtMS))
		if err != nil {
			return nil, err
		}
		return map[string]any{"count": b.Count, "reset_at_ms": b.ResetAt.UnixMilli()}, nil
	},
	"rate_store.size": func(_ context.Context, st *state, raw json.RawMessage) (any, error) {
		if _, err := args[struct{}](raw); err != nil {
			return nil, err
		}
		return map[string]any{"size": st.rates.Len()}, nil
	},
	"mfa_store.activate": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User   string `json:"user"`
			Secret string `json:"secret"`
			Step   int64  `json:"step"`
		}](raw)
		if err != nil {
			return nil, err
		}
		if err := st.mfaStore.SetPendingTOTP(ctx, a.User, a.Secret); err != nil {
			return nil, err
		}
		ok, err := st.mfaStore.ActivateTOTP(ctx, a.User, a.Secret, a.Step)
		if err != nil {
			return nil, err
		}
		return map[string]any{"activated": ok}, nil
	},
	"mfa.start_enrollment": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User        string `json:"user"`
			Issuer      string `json:"issuer"`
			AccountName string `json:"account_name"`
		}](raw)
		if err != nil {
			return nil, err
		}
		e, err := st.mfa.StartEnrollment(ctx, a.User, a.Issuer, a.AccountName)
		if err != nil {
			return nil, err
		}
		return map[string]any{"secret": e.Secret.Expose(), "provisioning_uri": e.ProvisioningURI.Expose()}, nil
	},
	"mfa.confirm_enrollment": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User string `json:"user"`
			Code string `json:"code"`
		}](raw)
		if err != nil {
			return nil, err
		}
		c, err := st.mfa.ConfirmEnrollment(ctx, a.User, a.Code)
		if err != nil {
			return nil, err
		}
		codes := make([]string, len(c.RecoveryCodes))
		for i, s := range c.RecoveryCodes {
			codes[i] = s.Expose()
		}
		return map[string]any{"confirmed": c.Confirmed, "recovery_codes": codes}, nil
	},
	"mfa.verify": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			User   string  `json:"user"`
			Code   string  `json:"code"`
			Method *string `json:"method"`
		}](raw)
		if err != nil {
			return nil, err
		}
		var method identity.MFAMethod
		if a.Method != nil {
			method = identity.MFAMethod(*a.Method)
			if method != identity.FactorTOTP && method != identity.FactorRecovery {
				return nil, &badArgs{"unknown method " + *a.Method}
			}
		}
		v, err := st.mfa.Verify(ctx, a.User, a.Code, method)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"valid": v.Valid, "reason": nil, "method": nil, "remaining_recovery_codes": nil}
		if v.Reason != "" {
			out["reason"] = v.Reason
		}
		if v.Method != "" {
			out["method"] = string(v.Method)
		}
		if v.Method == identity.FactorRecovery || v.RemainingRecoveryCodes != 0 {
			out["remaining_recovery_codes"] = v.RemainingRecoveryCodes
		}
		return out, nil
	},
	"mfa.regenerate_recovery_codes": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		list, err := st.mfa.RegenerateRecoveryCodes(ctx, a.User)
		if err != nil {
			return nil, err
		}
		codes := make([]string, len(list))
		for i, s := range list {
			codes[i] = s.Expose()
		}
		return map[string]any{"recovery_codes": codes}, nil
	},
	"mfa.disable": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		return map[string]any{}, st.mfa.Disable(ctx, a.User)
	},
	"mfa.status": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[userArg](raw)
		if err != nil {
			return nil, err
		}
		s, err := st.mfa.Status(ctx, a.User)
		if err != nil {
			return nil, err
		}
		return map[string]any{"status": string(s)}, nil
	},
}
