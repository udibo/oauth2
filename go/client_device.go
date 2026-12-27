package oauth2

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"time"
)

// DeviceAuthorizationResponse contains the code to poll and the URI and code
// to show the user. ExpiresAt and Interval can be passed directly to PollDeviceToken.
type DeviceAuthorizationResponse struct {
	DeviceCode, UserCode    Secret
	VerificationURI         string
	VerificationURIComplete Secret
	ExpiresAt               time.Time
	Interval                time.Duration
}

func positiveSeconds(raw json.RawMessage) (time.Duration, bool) {
	var seconds int64
	if err := json.Unmarshal(raw, &seconds); err != nil || seconds <= 0 || seconds > math.MaxInt64/int64(time.Second) {
		return 0, false
	}
	return time.Duration(seconds) * time.Second, true
}

// StartDeviceAuthorization requests a device code and user code for scope from
// the device authorization endpoint (RFC 8628).
func (c *DirectClient) StartDeviceAuthorization(ctx context.Context, scope Scope) (result *DeviceAuthorizationResponse, failure error) {
	defer finishClientExchange(ctx, &failure)
	endpoint, err := c.endpoint(ctx, "device_authorization_endpoint", c.options.DeviceAuthorizationEndpoint)
	if err != nil {
		return nil, err
	}
	form := url.Values{}
	if scope.Present() {
		form.Set("scope", scope.String())
	}
	started := c.options.Clock()
	fields, err := c.request(ctx, endpoint, form, 65536)
	if err != nil {
		return nil, err
	}
	device, deviceErr := NewSecret(memberString(fields, "device_code"))
	user, userErr := NewSecret(memberString(fields, "user_code"))
	grant := &DeviceAuthorizationResponse{DeviceCode: device, UserCode: user, VerificationURI: memberString(fields, "verification_uri"), Interval: 5 * time.Second}
	lifetime, ok := positiveSeconds(fields["expires_in"])
	if !ok || deviceErr != nil || userErr != nil || device.IsEmpty() || user.IsEmpty() || fields["error"] != nil || safeEndpoint(grant.VerificationURI, c.options.AllowLoopbackHTTP) != nil {
		return nil, errors.New("invalid device authorization response")
	}
	grant.ExpiresAt = started.Add(lifetime)
	if interval, present := fields["interval"]; present {
		grant.Interval, ok = positiveSeconds(interval)
		if !ok {
			return nil, errors.New("invalid device polling interval")
		}
	}
	if _, present := fields["verification_uri_complete"]; present {
		grant.VerificationURIComplete, err = NewSecret(memberString(fields, "verification_uri_complete"))
		if err != nil || safeEndpoint(grant.VerificationURIComplete.Expose(), c.options.AllowLoopbackHTTP) != nil {
			return nil, errors.New("invalid complete verification URI")
		}
	}
	return grant, nil
}

// PollDeviceTokenOptions controls PollDeviceToken. A zero Interval uses the
// server's interval or five seconds.
type PollDeviceTokenOptions struct {
	Interval time.Duration
	// ExpiresAt is when polling gives up, from the authorization's expires_in.
	// When zero, polling gives up 30 minutes after it starts.
	ExpiresAt time.Time
	// Wait may be supplied alongside a manual Clock. It must honor cancellation.
	Wait func(context.Context, time.Duration) error
}

func waitForDevicePoll(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

const defaultDevicePollLifetime = 30 * time.Minute

// PollDeviceToken exchanges the code immediately and handles authorization_pending
// and slow_down until the issuer responds, the code expires or ctx is canceled.
func (c *DirectClient) PollDeviceToken(ctx context.Context, code string, o PollDeviceTokenOptions) (result *ClientToken, failure error) {
	defer finishClientExchange(ctx, &failure)
	if code == "" || o.Interval < 0 {
		return nil, errors.New("device code and nonnegative interval required")
	}
	interval := o.Interval
	if interval == 0 {
		interval = 5 * time.Second
	}
	interval = max(time.Second, interval)
	if o.Wait == nil {
		o.Wait = waitForDevicePoll
	}
	if o.ExpiresAt.IsZero() {
		o.ExpiresAt = c.options.Clock().Add(defaultDevicePollLifetime)
	}
	var endpoint string
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !o.ExpiresAt.IsZero() && !c.options.Clock().Before(o.ExpiresAt) {
			return nil, upstreamError("invalid_grant", "device code expired before authorization", nil)
		}
		if endpoint == "" {
			var err error
			endpoint, err = c.endpoint(ctx, "token_endpoint", c.options.TokenEndpoint)
			if err != nil {
				return nil, err
			}
			continue
		}
		token, err := c.exchange(ctx, endpoint, url.Values{"grant_type": {string(DeviceCodeGrantType)}, "device_code": {code}})
		if err == nil {
			return token, nil
		}
		var e *Error
		if !errors.As(err, &e) || !e.IsUpstream() {
			return nil, err
		}
		switch e.Code() {
		case "slow_down":
			if interval > math.MaxInt64-5*time.Second {
				return nil, errors.New("device polling interval overflow")
			}
			interval += 5 * time.Second
		case "authorization_pending":
		default:
			return nil, err
		}
		delay := interval
		if !o.ExpiresAt.IsZero() {
			delay = min(delay, o.ExpiresAt.Sub(c.options.Clock()))
		}
		if delay > 0 {
			if err := o.Wait(ctx, delay); err != nil {
				return nil, err
			}
		}
	}
}
