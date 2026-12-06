package oauth2

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/felixge/httpsnoop"
)

// encodeURIComponent leaves these query-name characters unescaped.
var queryNameEscapes = strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*")

// RedactedRequestTarget retains the escaped path and query names, in order.
// It omits the authority and fragment. Names and paths must be safe to log.
func RedactedRequestTarget(u *url.URL) string {
	if u == nil || u.Opaque != "" {
		return "/"
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	var out strings.Builder
	out.WriteString(path)
	separator := "?"
	for field := range strings.SplitSeq(u.RawQuery, "&") {
		if field == "" {
			continue
		}
		raw, _, _ := strings.Cut(field, "=")
		name, err := url.QueryUnescape(raw)
		if err != nil {
			name = "[invalid]"
		}
		out.WriteString(separator)
		separator = "&"
		out.WriteString(queryNameEscapes.Replace(url.QueryEscape(name)))
		out.WriteString("=[redacted]")
	}
	return out.String()
}

type requestLogEntry struct {
	Method  string        `json:"method"`
	Target  string        `json:"target"`
	Status  int           `json:"status"`
	Elapsed time.Duration `json:"elapsed"`
}
type requestLogGroup struct {
	mu       sync.Mutex
	answered bool
	calls    []requestLogEntry
}

// A separate instance of the middleware groups only its own nested requests.
type requestLogKey byte

// RequestLogger reports method, redacted target, HTTP status and elapsed time
// through the supplied logger. Nested requests using the outer request context
// appear in completion order. A nested request finishing later gets its own
// record. The middleware preserves the response writer's optional interfaces.
func RequestLogger(logger *slog.Logger, clock Clock, next http.Handler) http.Handler {
	if logger == nil || clock == nil || next == nil {
		panic("oauth2: request logger requires a logger, clock and handler")
	}
	key := new(requestLogKey)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		if !logger.Enabled(ctx, slog.LevelInfo) {
			next.ServeHTTP(w, r)
			return
		}
		outer, _ := ctx.Value(key).(*requestLogGroup)
		group := outer
		if group == nil {
			group = new(requestLogGroup)
			r = r.WithContext(context.WithValue(ctx, key, group))
		}
		started := clock()
		entry := requestLogEntry{Method: r.Method, Target: RedactedRequestTarget(r.URL)}
		completed := false
		defer func() {
			end := clock()
			entry.Elapsed = end.Sub(started)
			if entry.Status == 0 {
				if completed {
					entry.Status = http.StatusOK
				} else {
					entry.Status = http.StatusInternalServerError
				}
			}
			group.mu.Lock()
			if outer != nil && !group.answered {
				group.calls = append(group.calls, entry)
				group.mu.Unlock()
				return
			}
			var calls []requestLogEntry
			if outer == nil {
				group.answered = true
				calls = group.calls
				group.calls = nil
			}
			group.mu.Unlock()
			record := slog.NewRecord(end, slog.LevelInfo, "HTTP request", 0)
			record.AddAttrs(slog.String("method", entry.Method), slog.String("target", entry.Target), slog.Int("status", entry.Status), slog.Duration("elapsed", entry.Elapsed))
			if len(calls) > 0 {
				record.AddAttrs(slog.Any("calls", calls))
			}
			if outer != nil {
				record.AddAttrs(slog.Bool("in_process", true))
			}
			_ = logger.Handler().Handle(ctx, record)
		}()
		next.ServeHTTP(statusWriter(w, &entry.Status), r)
		completed = true
	})
}

// Preserve informational responses without treating them as a final status.
func statusWriter(w http.ResponseWriter, status *int) http.ResponseWriter {
	mark := func(code int) {
		if *status == 0 && (code >= 200 || code == 101) {
			*status = code
		}
	}
	return httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(code int) { next(code); mark(code) }
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(b []byte) (int, error) { mark(200); return next(b) }
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(r io.Reader) (int64, error) { mark(200); return next(r) }
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc { return func() { mark(200); next() } },
		FlushError: func(next httpsnoop.FlushErrorFunc) httpsnoop.FlushErrorFunc {
			return func() error { mark(200); return next() }
		},
	})
}
