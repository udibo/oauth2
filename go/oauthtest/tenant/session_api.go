package tenant

import (
	"bytes"
	"cmp"
	"github.com/udibo/oauth2/go/internal/jsonobject"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/udibo/oauth2/go"
)

type sessionView struct {
	ID           string  `json:"id"`
	CreatedAt    string  `json:"createdAt"`
	LastActiveAt string  `json:"lastActiveAt"`
	IPAddress    *string `json:"ipAddress"`
	UserAgent    *string `json:"userAgent"`
	Current      bool    `json:"current"`
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
func iso(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
func emptyBody(r *http.Request) bool {
	if r.Body == nil {
		return true
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 65537))
	if e != nil || len(b) > 65536 {
		return false
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return true
	}
	object, e := jsonobject.Decode(b)
	return e == nil && len(object) == 0
}
func (s *browserStore) handle(w http.ResponseWriter, r *http.Request, token *oauth2.Token) {
	const base = "/api/account/sessions"
	path := r.URL.EscapedPath()
	if r.Method != http.MethodGet && !emptyBody(r) {
		problem(w, 400, "The request body must be empty", nil)
		return
	}
	s.mu.Lock()
	user := token.User.UserID()
	current := s.credentials[hash(token.AccessToken.Expose())].session
	if s.sessions[current] == nil {
		current = ""
	}
	switch {
	case path == base && r.Method == "GET":
		rows := []sessionView{}
		for id, row := range s.sessions {
			if row.user == user {
				rows = append(rows, sessionView{id, iso(row.created), iso(row.lastActive), optional(row.ipAddress), optional(row.userAgent), id == current})
			}
		}
		s.mu.Unlock()
		slices.SortFunc(rows, func(a, b sessionView) int {
			if a.Current != b.Current {
				if a.Current {
					return -1
				}
				return 1
			}
			if d := cmp.Compare(b.LastActiveAt, a.LastActiveAt); d != 0 {
				return d
			}
			return cmp.Compare(a.ID, b.ID)
		})
		jsonReply(w, 200, map[string]any{"sessions": rows})
	case path == base+"/revoke-others" && r.Method == "POST":
		if current == "" {
			s.mu.Unlock()
			problem(w, 409, "Session not found.", map[string]any{"reason": "current_session_required"})
			return
		}
		count := 0
		for id, row := range s.sessions {
			if row.user == user && id != current {
				s.end(id)
				count++
			}
		}
		s.mu.Unlock()
		jsonReply(w, 200, map[string]int{"revoked": count})
	case strings.HasPrefix(path, base+"/") && r.Method == "DELETE":
		id := strings.TrimPrefix(path, base+"/")
		if current != "" && id == current {
			s.mu.Unlock()
			problem(w, 409, "Use sign out to end the current session.", map[string]any{"reason": "current_session"})
			return
		}
		if row := s.sessions[id]; row == nil || row.user != user {
			s.mu.Unlock()
			problem(w, 404, "Session not found.", nil)
			return
		}
		s.end(id)
		s.mu.Unlock()
		w.WriteHeader(204)
	default:
		s.mu.Unlock()
		http.NotFound(w, r)
	}
}
