package oauth2

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
)

// CheckResource names the resource a permission check is about.
type CheckResource struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// PermissionCheck is a request to ask an authorization service whether a
// token's subject holds Permissions, optionally on Resource.
type PermissionCheck struct {
	// Endpoint is trusted application configuration. The bearer credential is
	// sent only to this endpoint, which must use HTTPS unless AllowLoopbackHTTP
	// is set, and redirects are refused.
	Endpoint    string
	AccessToken Secret
	Permissions []string
	Resource    *CheckResource
	HTTPClient  *http.Client
	// AllowLoopbackHTTP permits HTTP for a literal loopback Endpoint.
	AllowLoopbackHTTP bool
}

// PermissionCheckResult is the answer: each requested permission maps to
// whether it is held.
type PermissionCheckResult struct {
	Subject  string
	Resource *CheckResource
	Results  map[string]bool
}

// CheckPermissions asks the configured endpoint for a fresh authorization
// decision concerning the token's subject and the requested resource.
func CheckPermissions(ctx context.Context, o PermissionCheck) (result *PermissionCheckResult, failure error) {
	defer finishClientExchange(ctx, &failure)
	if err := safeEndpoint(o.Endpoint, o.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	if o.AccessToken.IsEmpty() || len(o.Permissions) == 0 || o.Resource != nil && (o.Resource.Type == "" || o.Resource.ID == "") {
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
	req.Header.Set("Authorization", "Bearer "+o.AccessToken.Expose())
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := protocolHTTPClient(o.HTTPClient).Do(req)
	if err != nil {
		return nil, upstreamError("temporarily_unavailable", "permission endpoint unavailable", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, checkRefusal(resp)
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
	if subject == "" {
		return nil, errors.New("missing permission check subject")
	}
	var resource *CheckResource
	if raw := doc["resource"]; raw != nil && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		obj, err := readMembers(raw)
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

var checkIdentifier = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
var checkDelay = regexp.MustCompile(`^[0-9]{1,9}$`)

func checkRefusal(resp *http.Response) *Error {
	err := upstreamError("server_error", "permission endpoint rejected request", nil)
	if resp.StatusCode >= 500 {
		err = upstreamError("temporarily_unavailable", "permission endpoint unavailable", nil)
	}
	if resp.StatusCode < 400 {
		return err
	}
	err.upstreamStatus = resp.StatusCode
	if values := resp.Header.Values("Retry-After"); len(values) == 1 && checkDelay.MatchString(values[0]) {
		n, _ := strconv.Atoi(values[0])
		err.retryAfterSeconds = &n
	}
	const limit = 64 << 10
	if data, e := io.ReadAll(io.LimitReader(resp.Body, limit+1)); e == nil && len(data) <= limit {
		if obj, e := readMembers(data); e == nil {
			if code := memberString(obj, "error"); checkIdentifier.MatchString(code) {
				err.upstreamCode = code
			}
		}
	}
	return err
}
