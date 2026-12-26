package bff

import (
	"github.com/udibo/oauth2/go/bff/internal/sessiontest"
	"time"
)

func init() {
	sessiontest.Bridge = sessiontest.Access[*Handler, SessionStore]{
		Clock:      func(h *Handler) time.Time { return h.opts.Clock() },
		Store:      (*Handler).sessionStore,
		CookieName: func(h *Handler) string { return h.cookieName(sessionCookie) },
		NewID:      cookieID,
	}
}
