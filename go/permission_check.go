package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

type CheckResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}
type PermissionCheck struct {
	// Endpoint is trusted application configuration. The bearer credential is
	// sent only to this HTTPS endpoint, and redirects are refused.
	Endpoint, AccessToken string
	Permissions           []string
	Resource              *CheckResource
	HTTPClient            *http.Client
}
type PermissionCheckResult struct {
	Subject  string
	Resource *CheckResource
	Results  map[string]bool
}

// CheckPermissions asks the configured endpoint for a fresh authorization
// decision concerning the token's subject and the requested resource.
func CheckPermissions(ctx context.Context, o PermissionCheck) (result *PermissionCheckResult, failure error) {
	defer finishClientExchange(ctx, &failure)
	if err := safeEndpoint(o.Endpoint, false); err != nil {
		return nil, err
	}
	if o.AccessToken == "" || len(o.Permissions) == 0 || o.Resource != nil && (o.Resource.Type == "" || o.Resource.ID == "") {
		return nil, errors.New("permission check requires a credential, permissions and a complete resource")
	}
	for _, p := range o.Permissions {
		if p == "" {
			return nil, errors.New("empty permission")
		}
	}
	body, err := json.Marshal(struct {
		Permissions []string       `json:"permissions"`
		Resource    *CheckResource `json:"resource,omitempty"`
	}{o.Permissions, o.Resource})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+o.AccessToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := protocolHTTPClient(o.HTTPClient).Do(req)
	if err != nil {
		return nil, upstreamError("temporarily_unavailable", "permission endpoint unavailable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		return nil, upstreamError("temporarily_unavailable", "permission endpoint unavailable", nil)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, upstreamError("server_error", "permission endpoint rejected request", nil)
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, upstreamError("temporarily_unavailable", "permission endpoint body unavailable", err)
	}
	if len(data) > limit {
		return nil, errors.New("permission response exceeded size limit")
	}
	doc, err := readMembers(data)
	if err != nil {
		return nil, err
	}
	subject := memberString(doc, "subject")
	if subject == "" || o.Resource != nil && doc["resource"] == nil {
		return nil, errors.New("missing permission check subject or resource")
	}
	var resource *CheckResource
	if doc["resource"] != nil && !bytes.Equal(bytes.TrimSpace(doc["resource"]), []byte("null")) {
		obj, err := readMembers(doc["resource"])
		if err != nil {
			return nil, err
		}
		resource = &CheckResource{Type: memberString(obj, "type"), ID: memberString(obj, "id")}
	}
	if o.Resource == nil && resource != nil || o.Resource != nil && (resource == nil || *resource != *o.Resource) {
		return nil, errors.New("permission response covers a different resource")
	}
	flags, err := readMembers(doc["results"])
	if err != nil {
		return nil, err
	}
	permissions := make(map[string]bool, len(o.Permissions))
	for _, p := range o.Permissions {
		switch string(flags[p]) {
		case "true":
			permissions[p] = true
		case "false":
			permissions[p] = false
		default:
			return nil, errors.New("missing or invalid permission decision")
		}
	}
	return &PermissionCheckResult{Subject: subject, Resource: resource, Results: permissions}, nil
}
