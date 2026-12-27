package oauth2

import (
	"context"
	"errors"
	"time"
)

// LogoutSubject identifies the OP session or user named by a verified logout token.
// When both fields are present, the session ID takes precedence.
type LogoutSubject struct {
	Subject string `json:"sub,omitempty"`
	// SID is nil only when the claim was absent. A present SID must be nonempty.
	SID *Secret `json:"sid,omitempty"`
}

const logoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// ErrInvalidLogoutToken identifies an invalid or unverifiable OIDC logout token.
var ErrInvalidLogoutToken = errors.New("invalid logout token")

// VerifyLogoutToken checks an issuer-signed OIDC Back-Channel Logout token for
// this client. Applications requiring replay detection can record the token
// after successful verification and before accepting a second delivery.
func (c *DirectClient) VerifyLogoutToken(ctx context.Context, compact string) (result LogoutSubject, failure error) {
	defer finishClientExchange(ctx, &failure)
	if c.Issuer() == "" || compact == "" {
		return LogoutSubject{}, ErrInvalidLogoutToken
	}
	payload, err := c.verifyIssuerJWT(ctx, compact, "", "jwt", "application/jwt", "logout+jwt", "application/logout+jwt")
	if err != nil {
		return LogoutSubject{}, err
	}
	return c.logoutSubject(payload)
}

func (c *DirectClient) logoutSubject(payload []byte) (LogoutSubject, error) {
	claims, err := readMembers(payload)
	if err != nil || memberString(claims, "iss") != c.Issuer() || !hasAudience(claims["aud"], c.ClientID()) || memberString(claims, "jti") == "" || claims["nonce"] != nil {
		return LogoutSubject{}, ErrInvalidLogoutToken
	}
	now := time.Unix(c.options.Clock().Unix(), 0)
	issued, iatOK := numericDate(claims["iat"])
	exp, expOK := numericDate(claims["exp"])
	if !iatOK || !expOK || issued.After(now.Add(DefaultIDTokenClockTolerance)) || !now.Before(exp.Add(DefaultIDTokenClockTolerance)) {
		return LogoutSubject{}, ErrInvalidLogoutToken
	}
	if raw := claims["nbf"]; raw != nil {
		nbf, ok := numericDate(raw)
		if !ok || nbf.After(now.Add(DefaultIDTokenClockTolerance)) {
			return LogoutSubject{}, ErrInvalidLogoutToken
		}
	}
	events, err := readMembers(claims["events"])
	if err != nil {
		return LogoutSubject{}, ErrInvalidLogoutToken
	}
	if _, err := readMembers(events[logoutEvent]); err != nil {
		return LogoutSubject{}, ErrInvalidLogoutToken
	}
	subject := LogoutSubject{Subject: memberString(claims, "sub")}
	if claims["sid"] != nil {
		sid, err := NewSecret(memberString(claims, "sid"))
		if err != nil || sid.IsEmpty() {
			return LogoutSubject{}, ErrInvalidLogoutToken
		}
		subject.SID = &sid
	}
	if subject.Subject == "" && (subject.SID == nil || claims["sub"] != nil) {
		return LogoutSubject{}, ErrInvalidLogoutToken
	}
	return subject, nil
}
