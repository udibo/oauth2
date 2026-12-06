package contracttest

import (
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/udibo/oauth2/go"
	"github.com/udibo/oauth2/go/oauthtest/tenant"
)

// TenantFixture exposes a tenant handler and the setup operations used by the
// reference contract. SignInAs selects the person for the next browser flow.
// Issuance, refresh, introspection and application operations use real HTTP.
type TenantFixture interface {
	http.Handler
	AddUser(context.Context, tenant.User) error
	AddOrganization(tenant.Organization) error
	AddMember(string, string, tenant.Membership) error
	RemoveMember(string, string)
	DefineOrganizationRole(tenant.OrganizationRole) (string, error)
	LinkAccount(string, tenant.LinkedAccount) (string, error)
	DeregisterPermission(string)
	RegisterResourceType(string) error
	Grant(tenant.Grant) error
	SignInAs(string, tenant.SignIn) error
	AddClient(context.Context, tenant.Client) error
}

// TenantOptions names the issuer, the pre-registered interactive client's
// credentials and redirect, and the TypeScript reference checkout with its
// development dependencies installed. Node must be on PATH.
type TenantOptions struct {
	Issuer, ClientID, ClientSecret, RedirectURI string
	ReferenceDirectory                          string
}

//go:embed testdata/tenant.contract.test.ts
var tenantAdapter string

//go:embed testdata/tenant-vitest.config.mjs
var tenantVitestConfig string

// Tenant runs the upstream tenant contract against fixture. It fails when
// any case is skipped, the runner fails, or no assertions ran.
func Tenant(t *testing.T, fixture TenantFixture, options TenantOptions) {
	t.Helper()
	origin, err := url.Parse(options.Issuer)
	if err != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Scheme+"://"+origin.Host != options.Issuer || options.ClientID == "" || options.ClientSecret == "" || options.RedirectURI == "" || options.ReferenceDirectory == "" {
		t.Fatal("invalid tenant contract configuration")
	}
	seedKey := oauth2.NewVerifier()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/_fixture" {
			r.Host = origin.Host
			r.URL.Scheme = origin.Scheme
			r.URL.Host = origin.Host
			fixture.ServeHTTP(w, r)
			return
		}
		if r.Method != "POST" || r.Header.Get("X-Fixture-Key") != seedKey {
			http.NotFound(w, r)
			return
		}
		var seed struct {
			Op, ID, Slug, Email, Org, User, Provider, Secret string
			Password, EmailVerified                          *bool
			Permissions, Scopes                              []string
			Grant                                            tenant.Grant
		}
		if e := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&seed); e != nil {
			http.Error(w, "invalid fixture input", 400)
			return
		}
		ctx := r.Context()
		var e error
		var result string
		switch seed.Op {
		case "user":
			e = fixture.AddUser(ctx, tenant.User{ID: seed.ID, Username: seed.ID, Email: seed.Email, EmailVerified: seed.EmailVerified, HasPassword: seed.Password, Permissions: seed.Permissions})
		case "org":
			e = fixture.AddOrganization(tenant.Organization{ID: seed.ID, Slug: seed.Slug})
		case "member":
			e = fixture.AddMember(seed.Org, seed.User, tenant.Membership{Roles: []string{"member"}, Permissions: seed.Permissions})
		case "remove":
			fixture.RemoveMember(seed.Org, seed.User)
		case "role":
			result, e = fixture.DefineOrganizationRole(tenant.OrganizationRole{Slug: seed.Slug, Permissions: seed.Permissions})
		case "link":
			var email *string
			if seed.Email != "" {
				email = &seed.Email
			}
			result, e = fixture.LinkAccount(seed.User, tenant.LinkedAccount{Provider: seed.Provider, Email: email})
		case "deregister":
			fixture.DeregisterPermission(seed.ID)
		case "grant":
			e = fixture.RegisterResourceType(seed.Grant.Resource.Type)
			if e == nil {
				e = fixture.Grant(seed.Grant)
			}
		case "choose":
			e = fixture.SignInAs(seed.User, tenant.SignIn{OrganizationID: seed.Org})
		case "machine":
			e = fixture.AddClient(ctx, tenant.Client{ID: seed.ID, Secret: seed.Secret, Grants: []oauth2.GrantType{oauth2.ClientCredentialsGrantType}, Scopes: seed.Scopes, MachinePermissions: seed.Permissions})
		default:
			http.Error(w, "unknown seed operation", 400)
			return
		}
		if e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(result)
	}))
	defer server.Close()
	dir := t.TempDir()
	reference, err := filepath.Abs(options.ReferenceDirectory)
	if err != nil {
		t.Fatal(err)
	}
	suitePath, _ := json.Marshal(filepath.ToSlash(filepath.Join(reference, "src/testing/contract/tenant.ts")))
	suite := strings.Replace(tenantAdapter, `"__TENANT_REFERENCE__"`, string(suitePath), 1)
	for name, contents := range map[string]string{"tenant.contract.test.ts": suite, "tenant-vitest.config.mjs": tenantVitestConfig} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	report := filepath.Join(dir, "suite.json")
	cmd := exec.CommandContext(t.Context(), "node", filepath.Join(reference, "node_modules/vitest/vitest.mjs"), "run", "--config", "tenant-vitest.config.mjs", "tenant.contract.test.ts", "--reporter=json", "--outputFile="+report)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "TENANT_FIXTURE_URL="+server.URL, "TENANT_FIXTURE_KEY="+seedKey, "TENANT_CLIENT_ID="+options.ClientID, "TENANT_CLIENT_SECRET="+options.ClientSecret, "TENANT_ISSUER="+options.Issuer, "TENANT_REDIRECT="+options.RedirectURI)
	output, err := cmd.CombinedOutput()
	var result struct {
		NumPassedTests, NumFailedTests, NumPendingTests int
		TestResults                                     []struct {
			AssertionResults []struct {
				FullName, Status string
				FailureMessages  []string
			}
		}
	}
	data, readErr := os.ReadFile(report)
	if readErr != nil || json.Unmarshal(data, &result) != nil {
		t.Fatalf("tenant suite: %v %s", err, output)
	}
	for _, suite := range result.TestResults {
		for _, test := range suite.AssertionResults {
			if test.Status != "passed" {
				t.Errorf("%s: %s: %s", test.FullName, test.Status, test.FailureMessages)
			}
		}
	}
	t.Logf("tenant contract: %d passed", result.NumPassedTests)
	if err != nil || result.NumFailedTests != 0 || result.NumPendingTests != 0 || result.NumPassedTests == 0 {
		t.Fatalf("tenant suite: %d passed, %d failed, %d pending: %v %s", result.NumPassedTests, result.NumFailedTests, result.NumPendingTests, err, output)
	}
}
