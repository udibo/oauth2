package identity

import "context"

type CaptchaContext struct{ IP, Action string }
type CaptchaResult struct {
	Success bool
	Score   *float64
}
type CaptchaProvider func(context.Context, string, CaptchaContext) (CaptchaResult, error)
type CaptchaOptions struct {
	Provider CaptchaProvider
	// AllowOnOutage explicitly allows a degraded result when the provider fails.
	AllowOnOutage bool
}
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
