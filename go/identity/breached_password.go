package identity

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// BreachedPasswordOptions configures a HIBP-compatible range service. Only the
// first five uppercase SHA-1 hex digits and a padding request are transmitted.
type BreachedPasswordOptions struct {
	Client           *http.Client
	BaseURL          string
	Threshold        int
	Timeout          time.Duration
	MaxResponseBytes int64
	AllowOnOutage    bool
	// Unavailable observes an outage without receiving password or digest data.
	Unavailable func(context.Context, bool)
}

// NewBreachedPasswordValidator returns a password policy check that refuses
// passwords seen in at least Threshold breaches. The check returns a public
// reason, or an empty string when the password is allowed.
func NewBreachedPasswordValidator(o BreachedPasswordOptions) (func(context.Context, string) (string, error), error) {
	if o.Threshold < 0 || o.Timeout < 0 || o.MaxResponseBytes < 0 || o.MaxResponseBytes == 1<<63-1 {
		return nil, errors.New("invalid breached password validator options")
	}
	if o.Threshold == 0 {
		o.Threshold = 1
	}
	if o.Timeout == 0 {
		o.Timeout = 3 * time.Second
	}
	if o.MaxResponseBytes == 0 {
		o.MaxResponseBytes = 1 << 20
	}
	if o.BaseURL == "" {
		o.BaseURL = "https://api.pwnedpasswords.com/range/"
	}
	u, err := url.Parse(o.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid breached password service URL")
	}
	client := http.Client{}
	if o.Client != nil {
		client = *o.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return func(ctx context.Context, password string) (string, error) {
		sum := sha1.Sum([]byte(password))
		hash := strings.ToUpper(hex.EncodeToString(sum[:]))
		reqCtx, cancel := context.WithTimeout(ctx, o.Timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.JoinPath(hash[:5]).String(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Add-Padding", "true")
		found, err := breachRange(&client, req, hash[5:], o)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if err != nil {
			if o.Unavailable != nil {
				o.Unavailable(ctx, o.AllowOnOutage)
			}
			if o.AllowOnOutage {
				return "", nil
			}
			return "The password couldn't be checked against known breaches; try again.", nil
		}
		if found {
			return "This password has appeared in a data breach; choose a different one.", nil
		}
		return "", nil
	}, nil
}

func breachRange(c *http.Client, r *http.Request, suffix string, o BreachedPasswordOptions) (bool, error) {
	res, err := c.Do(r)
	if err != nil {
		return false, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 || res.ContentLength > o.MaxResponseBytes {
		return false, errors.New("range lookup unavailable")
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, o.MaxResponseBytes+1))
	if err != nil || int64(len(data)) > o.MaxResponseBytes {
		return false, errors.New("incomplete range response")
	}
	haveRows := false
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		hash, count, ok := strings.Cut(line, ":")
		if !ok || len(hash) != 35 || strings.Trim(hash, "0123456789ABCDEF") != "" {
			return false, errors.New("invalid range response")
		}
		n, err := strconv.ParseUint(count, 10, 64)
		if err != nil {
			return false, errors.New("invalid range count")
		}
		haveRows = true
		if hash == suffix && n >= uint64(o.Threshold) {
			return true, nil
		}
	}
	if !haveRows {
		return false, errors.New("empty range response")
	}
	return false, nil
}
