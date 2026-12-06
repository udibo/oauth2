package identity

import (
	"context"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// PasswordPolicy measures length in UTF-16 code units, as the reference API
// does. Nil bounds default to 8 and 256. A validator returns an issue for a
// rejected password and an error when it could not perform its check.
type PasswordPolicy struct {
	MinLength, MaxLength *int
	Validators           []func(context.Context, string) (string, error)
}

// Check collects every policy issue. A validator error stops the check.
func (p PasswordPolicy) Check(ctx context.Context, password string) ([]string, error) {
	minLength, maxLength := 8, 256
	if p.MinLength != nil {
		minLength = *p.MinLength
	}
	if p.MaxLength != nil {
		maxLength = *p.MaxLength
	}
	if !utf8.ValidString(password) {
		return []string{"Password must be valid UTF-8."}, nil
	}
	length := 0
	for _, r := range password {
		length += utf16.RuneLen(r)
	}
	var issues []string
	if length < minLength {
		issues = append(issues, fmt.Sprintf("Password must be at least %d characters.", minLength))
	}
	if length > maxLength {
		issues = append(issues, fmt.Sprintf("Password must be at most %d characters.", maxLength))
	}
	for _, validate := range p.Validators {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		issue, err := validate(ctx, password)
		if err != nil {
			return nil, err
		}
		if issue != "" {
			issues = append(issues, issue)
		}
	}
	return issues, ctx.Err()
}

// Require returns weak_password on a rejection or validator failure.
func (p PasswordPolicy) Require(ctx context.Context, password string) error {
	issues, err := p.Check(ctx, password)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e, ok := err.(*AccountError); ok {
		return e
	}
	if err != nil || len(issues) > 0 {
		return &AccountError{Code: "weak_password"}
	}
	return nil
}
