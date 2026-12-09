package bff

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"

	"github.com/udibo/oauth2/go"
)

// LogoutBinding scopes an OP session or subject to its issuer and client.
type LogoutBinding struct {
	Issuer   string `json:"iss"`
	ClientID string `json:"aud"`
	oauth2.LogoutSubject
}

// BackchannelLogoutStore atomically ends every matching live session. A SID
// limits the match to that SID even when a subject is also present.
type BackchannelLogoutStore interface {
	DestroyByLogout(context.Context, LogoutBinding) error
}

// BackchannelLogoutOptions enables the server-to-server logout receiver.
// Store must address the same sessions as Options.Sessions.
type BackchannelLogoutOptions struct {
	Store BackchannelLogoutStore
	// VerifyLogoutToken defaults to the direct client's issuer-key verifier.
	VerifyLogoutToken func(context.Context, string) (oauth2.LogoutSubject, error)
	// MaxBodyBytes defaults to 64 KiB.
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
	if err != nil || subject == (oauth2.LogoutSubject{}) {
		return errRequest
	}
	if err = o.Store.DestroyByLogout(r.Context(), h.logoutBinding(subject)); err != nil {
		return err
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// DestroyByLogout deletes every session bound to the issuer, client and subject
// or sid of a back-channel logout token.
func (s *MemorySessionStore) DestroyByLogout(ctx context.Context, target LogoutBinding) error {
	if target.Issuer == "" || target.ClientID == "" || target.LogoutSubject == (oauth2.LogoutSubject{}) {
		return errors.New("missing issuer, client, or logout subject")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	for key, row := range s.rows {
		binding := row.logout
		if binding.Issuer != target.Issuer || binding.ClientID != target.ClientID {
			continue
		}
		if target.SID != "" && binding.SID == target.SID || target.SID == "" && binding.Subject == target.Subject {
			delete(s.rows, key)
		}
	}
	return nil
}
