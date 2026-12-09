package identity

import "context"

// CaptchaContext tells the provider the client IP and the action being
// protected.
type CaptchaContext struct{ IP, Action string }

// CaptchaResult is a provider's answer. Score is set by score-based providers.
type CaptchaResult struct {
	Success bool
	Score   *float64
}

// CaptchaProvider verifies a CAPTCHA token with its vendor.
type CaptchaProvider func(context.Context, string, CaptchaContext) (CaptchaResult, error)

// CaptchaOptions controls VerifyCaptcha.
type CaptchaOptions struct {
	Provider CaptchaProvider
	// AllowOnOutage explicitly allows a degraded result when the provider fails.
	AllowOnOutage bool
}

// CaptchaOutcome is VerifyCaptcha's decision. Degraded reports that an outage
// was allowed through.
type CaptchaOutcome struct {
	Allowed, Challenged, Degraded bool
	Score                         *float64
}

// VerifyCaptcha distinguishes a missing or rejected token from a provider
// outage. A canceled request always returns its context error.
func VerifyCaptcha(ctx context.Context, token string, details CaptchaContext, options CaptchaOptions) (CaptchaOutcome, error) {
	if err := ctx.Err(); err != nil {
		return CaptchaOutcome{}, err
	}
	if options.Provider == nil {
		return CaptchaOutcome{Allowed: true}, nil
	}
	out := CaptchaOutcome{Challenged: true}
	if token == "" {
		return out, nil
	}
	result, err := options.Provider(ctx, token, details)
	if canceled := ctx.Err(); canceled != nil {
		return CaptchaOutcome{}, canceled
	}
	if err != nil {
		out.Degraded = true
		out.Allowed = options.AllowOnOutage
		return out, nil
	}
	out.Allowed, out.Score = result.Success, result.Score
	return out, nil
}
