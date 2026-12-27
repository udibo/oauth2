package bff

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
)

// LogoutBinding scopes an OP session or subject to its issuer and client.
type LogoutBinding struct {
	Issuer   string `json:"iss"`
	ClientID string `json:"aud"`
	oauth2.LogoutSubject
}

// Keep the stored binding independent of later changes to the supplied SID.
func (b LogoutBinding) clone() LogoutBinding {
	if b.SID != nil {
		b.SID = new(*b.SID)
	}
	return b
}

// BackchannelLogoutStore atomically ends every matching live session (see
// [LogoutBinding.Matches]). A SID limits the match to that SID even when a
// subject is also present, except for sessions that recorded no SID, which
// match on the subject.
type BackchannelLogoutStore interface {
	DestroyByLogout(context.Context, LogoutBinding) error
}

// Matches reports whether a back-channel logout target names a session's
// binding: the same issuer and client, and either the same SID or, when the
// target has no SID or the session recorded none, the same subject. The
// subject is the OP's verified sub, never the user ResolveUser returned. A
// [BackchannelLogoutStore] that filters in its own query applies the same rule.
func (target LogoutBinding) Matches(binding LogoutBinding) bool {
	if binding.Issuer != target.Issuer || binding.ClientID != target.ClientID {
		return false
	}
	if target.SID != nil {
		if target.SID.IsEmpty() {
			return false
		}
		if binding.SID != nil {
			return binding.SID.Equal(*target.SID)
		}
	}
	return target.Subject != "" && binding.Subject == target.Subject
}

// BackchannelLogoutOptions enables the server-to-server logout receiver.
// Store must address the same sessions as Options.Sessions.
type BackchannelLogoutOptions struct {
	Store BackchannelLogoutStore
	// VerifyLogoutToken defaults to the direct client's issuer-key verifier.
	VerifyLogoutToken func(context.Context, string) (oauth2.LogoutSubject, error)
	// MaxBodyBytes defaults to 64 KiB.
	// Replay, when set, refuses a logout token whose jti was already used
	// (OpenID Connect Back-Channel Logout 1.0 section 2.6): after the token
	// verifies, the receiver spends "logout-token:<jti>" until the token's exp plus clock tolerance
	// and answers 400 for a key already spent, or for a verified token without
	// a string jti or a numeric exp. A MemoryDPoPReplayStore works for one
	// instance; share a store across instances. Without it a replayed token
	// is accepted again, which only repeats a sign-out.
	Replay       oauth2.DPoPReplayStore
	MaxBodyBytes int64
}

func (h *Handler) logoutBinding(subject oauth2.LogoutSubject) LogoutBinding {
	return LogoutBinding{Issuer: h.opts.Client.Issuer(), ClientID: h.opts.Client.ClientID(), LogoutSubject: subject}
}

func (h *Handler) backchannel(w http.ResponseWriter, r *http.Request) error {
	o := h.opts.BackchannelLogout
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || len(r.Header.Values("Content-Type")) != 1 || media != "application/x-www-form-urlencoded" {
		return errRequest
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, o.MaxBodyBytes))
	if err != nil {
		return errRequest
	}
	form, err := url.ParseQuery(string(body))
	tokens := form["logout_token"]
	if err != nil || len(tokens) != 1 || tokens[0] == "" {
		return errRequest
	}
	subject, err := o.VerifyLogoutToken(r.Context(), tokens[0])
	if err != nil || !validLogoutSubject(subject) {
		return errRequest
	}
	if o.Replay != nil {
		fresh, err := spendLogoutToken(r.Context(), o.Replay, tokens[0])
		if err != nil {
			return err
		}
		if !fresh {
			return errRequest
		}
	}
	if err = o.Store.DestroyByLogout(r.Context(), h.logoutBinding(subject)); err != nil {
		return err
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

func validLogoutSubject(subject oauth2.LogoutSubject) bool {
	if subject.SID != nil {
		return !subject.SID.IsEmpty()
	}
	return subject.Subject != ""
}

// spendLogoutToken spends a verified logout token's jti until its exp plus clock tolerance. It
// answers false for a jti already spent and for a token without a string jti
// or a numeric exp within ±2^53 seconds.
func spendLogoutToken(ctx context.Context, replay oauth2.DPoPReplayStore, token string) (bool, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false, nil
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false, nil
	}
	var claims struct {
		JTI *string  `json:"jti"`
		Exp *float64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.JTI == nil || *claims.JTI == "" || claims.Exp == nil || math.IsNaN(*claims.Exp) || math.Abs(*claims.Exp) > 1<<53 {
		return false, nil
	}
	sec := math.Ceil(*claims.Exp)
	return replay.Spend(ctx, "logout-token:"+*claims.JTI, time.Unix(int64(sec), 0).Add(oauth2.DefaultIDTokenClockTolerance))
}

// DestroyByLogout deletes every session bound to the issuer, client and subject
// or sid of a back-channel logout token.
func (s *MemorySessionStore) DestroyByLogout(ctx context.Context, target LogoutBinding) error {
	if target.Issuer == "" || target.ClientID == "" || !validLogoutSubject(target.LogoutSubject) {
		return errors.New("missing issuer, client, or logout subject")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for key, row := range s.rows {
		binding := row.logout
		if target.Matches(binding) {
			delete(s.rows, key)
		}
	}
	return nil
}
