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

// RevocableSessions ends a user's sessions. Each method returns how many
// sessions ended.
type RevocableSessions interface {
	RevokeAllByUser(context.Context, string) (int, error)
	RevokeOthers(ctx context.Context, user, keepSessionID string) (int, error)
}

// ListableSessions lists a user's live sessions for an account page.
type ListableSessions interface {
	ListSessions(ctx context.Context, user string) ([]SessionSummary, error)
}

// RecentlyAuthenticated checks the inclusive freshness window. An unknown
// time is never recent. A time after now, from another instance's clock, is
// recent only while it is within maxAge of now and no more than a minute
// ahead, so a skewed or corrupted timestamp cannot stay fresh for longer
// than maxAge.
func RecentlyAuthenticated(authenticatedAt time.Time, maxAge time.Duration, now time.Time) bool {
	age := now.Sub(authenticatedAt)
	return authenticatedAt.After(time.Unix(0, 0)) && age <= maxAge && -age <= min(maxAge, time.Minute)
}
