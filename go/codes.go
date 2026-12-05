package oauth2

// Status and title of the protocol errors defined in spec/errors.yaml.
var errorCodes = map[string]struct {
	status int
	title  string
}{
	"invalid_request":            {400, "Invalid Request"},
	"invalid_client":             {401, "Invalid Client"},
	"invalid_grant":              {400, "Invalid Grant"},
	"unauthorized_client":        {400, "Unauthorized Client"},
	"unsupported_grant_type":     {400, "Unsupported Grant Type"},
	"invalid_scope":              {400, "Invalid Scope"},
	"access_denied":              {401, "Access Denied"},
	"unsupported_response_type":  {400, "Unsupported Response Type"},
	"server_error":               {500, "Server Error"},
	"temporarily_unavailable":    {503, "Temporarily Unavailable"},
	"unsupported_token_type":     {400, "Unsupported Token Type"},
	"invalid_token":              {401, "Invalid Token"},
	"insufficient_scope":         {403, "Insufficient Scope"},
	"insufficient_permissions":   {403, "Insufficient Permissions"},
	"invalid_target":             {400, "Invalid Target"},
	"invalid_dpop_proof":         {400, "Invalid DPoP Proof"},
	"use_dpop_nonce":             {400, "Use DPoP Nonce"},
	"authorization_pending":      {400, "Authorization Pending"},
	"slow_down":                  {400, "Slow Down"},
	"expired_token":              {400, "Expired Token"},
	"login_required":             {400, "Login Required"},
	"consent_required":           {400, "Consent Required"},
	"interaction_required":       {400, "Interaction Required"},
	"account_selection_required": {400, "Account Selection Required"},
	"request_not_supported":      {400, "Request Not Supported"},
	"request_uri_not_supported":  {400, "Request URI Not Supported"},
	"not_found":                  {404, "Not Found"},
}
