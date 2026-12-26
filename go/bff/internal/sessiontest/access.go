// Package sessiontest connects bff to bfftest without exposing a handler's
// session store to applications or creating an import cycle.
package sessiontest

import "time"

// Access is installed once by bff during package initialization. Each call
// reads the given handler's own configuration.
type Access[H, S any] struct {
	Clock      func(H) time.Time
	Store      func(H, func(string)) S
	CookieName func(H) string
	NewID      func() string
}

// Bridge holds Access[*bff.Handler, bff.SessionStore].
var Bridge any
