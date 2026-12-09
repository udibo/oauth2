package identity

import (
	"context"
	"strings"
)

// IdentifierKind chooses the lookup used by a sign-in form.
type IdentifierKind string

const (
	// EmailIdentifier is an email address.
	EmailIdentifier IdentifierKind = "email"
	// PhoneIdentifier is a phone number.
	PhoneIdentifier IdentifierKind = "phone"
	// UsernameIdentifier is anything else.
	UsernameIdentifier IdentifierKind = "username"
)

// The ECMAScript whitespace set is part of cross-language identifier matching.
const identifierSpaces = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

// ClassifyIdentifier guesses what a sign-in form's identifier is: an email
// address when it has an @, a phone number when it is at least seven digits
// with phone punctuation, and a username otherwise.
func ClassifyIdentifier(identifier string) IdentifierKind {
	s := strings.Trim(identifier, identifierSpaces)
	if strings.Contains(s, "@") {
		return EmailIdentifier
	}
	s = strings.TrimPrefix(s, "+")
	digits := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits++
			continue
		}
		if !strings.ContainsRune("-()."+identifierSpaces, r) {
			return UsernameIdentifier
		}
	}
	if digits >= 7 {
		return PhoneIdentifier
	}
	return UsernameIdentifier
}

// IdentifierLookup finds the user for one kind of identifier. It reports false
// when there is none.
type IdentifierLookup[U any] func(context.Context, string) (U, bool, error)

// IdentifierLookups maps each identifier kind to its lookup.
type IdentifierLookups[U any] map[IdentifierKind]IdentifierLookup[U]

// Resolve dispatches once. An omitted kind and an unknown account have the
// same result. An application can use Resolve as its identifier lookup.
func (l IdentifierLookups[U]) Resolve(ctx context.Context, identifier string) (U, bool, error) {
	var zero U
	if err := ctx.Err(); err != nil {
		return zero, false, err
	}
	s := strings.Trim(identifier, identifierSpaces)
	if fn := l[ClassifyIdentifier(s)]; fn != nil {
		return fn(ctx, s)
	}
	return zero, false, nil
}
