package identity

import (
	"context"
	"time"
)

// SessionSummary is a display record. ID is independent of browser credentials.
type SessionSummary struct {
	ID                    string
	CreatedAt, LastSeenAt time.Time
	UserAgent, Location   string
}
type RevocableSessions interface {
	RevokeAllByUser(context.Context, string) (int, error)
	RevokeOthers(ctx context.Context, user, keepSessionID string) (int, error)
}
type ListableSessions interface {
	ListSessions(ctx context.Context, user string) ([]SessionSummary, error)
}

// RecentlyAuthenticated checks the inclusive freshness window. Unknown and
// future authentication times cannot prove recent authentication.
func RecentlyAuthenticated(authenticatedAt time.Time, maxAge time.Duration, now time.Time) bool {
	return authenticatedAt.After(time.Unix(0, 0)) && !authenticatedAt.After(now) && now.Sub(authenticatedAt) <= maxAge
}
