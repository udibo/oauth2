package identityharness

import (
	"context"
	"encoding/json"
	"time"

	"github.com/udibo/oauth2/go/identity"
)

type opFunc func(context.Context, *state, json.RawMessage) (any, error)

func args[T any](raw json.RawMessage) (T, error) {
	var v T
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	err := decode(bytesReader(raw), &v)
	return v, err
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

var ops = map[string]opFunc{
	"users.get": func(ctx context.Context, st *state, raw json.RawMessage) (any, error) {
		a, err := args[struct {
			ID string `json:"id"`
		}](raw)
		if err != nil {
			return nil, err
		}
		cred, err := st.users.GetCredential(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		legacy, err := st.users.GetLegacyCredential(ctx, a.ID)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"has_credential": cred != nil, "credential_params": nil, "legacy": legacy != nil, "verified": st.users.verified(a.ID)}
		if cred != nil && cred.Params != nil {
			out["credential_params"] = map[string]any{"algorithm": cred.Params.Algorithm, "iterations": cred.Params.Iterations}
		}
		return out, nil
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
		if v.Method == identity.FactorRecovery {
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
