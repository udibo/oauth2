package oauth2

import (
	"context"
	"errors"
	"fmt"
)

// checkStoredBinding reads a DPoP-bound token back before it is delivered. A
// store that drops the key would leave a token that works without a proof.
func checkStoredBinding(ctx context.Context, store TokenStore, t *Token, grant GrantType) error {
	if t.Confirmation == nil {
		return nil
	}
	stored, err := store.GetToken(ctx, t.AccessToken.Expose())
	if err != nil {
		return err
	}
	halves := []*Token{stored}
	if t.Refresh != nil {
		refresh, err := store.GetRefreshToken(ctx, t.Refresh.Value.Expose())
		if err != nil {
			return err
		}
		halves = append(halves, refresh)
	}
	var missing, changed bool
	for _, half := range halves {
		if half == nil {
			missing = true
		} else if half.Confirmation == nil || *half.Confirmation != *t.Confirmation {
			changed = true
		}
	}
	if !missing && !changed {
		return nil
	}
	if t.Refresh != nil && t.Refresh.FamilyID != "" {
		_, err = store.RevokeFamily(ctx, t.Refresh.FamilyID)
	} else {
		_, err = store.Revoke(ctx, t.AccessToken.Expose(), AccessTokenHint)
	}
	// Replay can revoke the committed pair before this read.
	if !changed && (grant == AuthorizationCodeGrantType || grant == RefreshTokenGrantType) {
		return oauthFailure("invalid_grant")
	}
	return bindingLost("token store lost the DPoP binding", err)
}

// bindingLost hides the revocation error's type, because the server answers
// nothing when an error unwraps to context.Canceled.
func bindingLost(message string, revoke error) error {
	if revoke == nil {
		return errors.New(message)
	}
	return fmt.Errorf("%s; revoking it failed: %s", message, revoke.Error())
}
