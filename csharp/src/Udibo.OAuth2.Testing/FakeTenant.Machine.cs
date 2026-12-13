using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

public sealed partial class FakeTenant
{
    private const string ReadOrganizations = "identity:organizations:read";
    private sealed class TenantPolicy(TimeProvider time) : ITokenPolicy<App, Person>
    {
        private readonly DefaultTokenPolicy<App, Person> defaults = new(time);
        public Task<ScopeDecision> AcceptedScopeAsync(App client, Person? user, Scope? scope, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (user == null && scope != null && scope.Tokens.Any(s => s is not (ReadOrganizations or "identity:organizations:write") || client.Scopes?.Contains(s) != true))
                return Task.FromResult<ScopeDecision>(new ScopeDecision.Reject());
            return defaults.AcceptedScopeAsync(client, user, scope, cancellationToken);
        }
        public Task<DateTimeOffset?> AccessTokenExpiresAtAsync(App client, Person? user, Scope? scope, CancellationToken cancellationToken = default) => defaults.AccessTokenExpiresAtAsync(client, user, scope, cancellationToken);
        public Task<DateTimeOffset?> RefreshTokenExpiresAtAsync(App client, Person user, Scope? scope, CancellationToken cancellationToken = default) => defaults.RefreshTokenExpiresAtAsync(client, user, scope, cancellationToken);
        public Task<DateTimeOffset?> RefreshTokenFamilyExpiresAtAsync(App client, Person? user, DateTimeOffset familyCreatedAt, Scope? scope, CancellationToken cancellationToken = default) => defaults.RefreshTokenFamilyExpiresAtAsync(client, user, familyCreatedAt, scope, cancellationToken);
    }

    /// <summary>Register a client credentials application. Reading grants requires both resource_grants.read and identity:organizations:read.</summary>
    public FakeTenantClient AddMachineClient(IEnumerable<string> scopes, IEnumerable<string> permissions, bool confidential = true)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(permissions);
        var registration = new FakeTenantClient(Id(), confidential ? Pkce.GenerateVerifier() : null);
        var app = new App(registration.Id, new HashSet<GrantType> { GrantType.ClientCredentials }, [], new(scopes, StringComparer.Ordinal), permissions.Contains("resource_grants.read", StringComparer.Ordinal));
        server.Clients.Register(app, registration.Secret);
        return registration;
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Globalization", "CA1308", Justification = "Tenant role slugs use lowercase ASCII on the wire.")]
    private static string Slug(string[] permissions)
    {
        var builder = new System.Text.StringBuilder();
        bool separator = false;
        foreach (var c in string.Join("-", permissions).ToLowerInvariant())
        {
            if (!char.IsAsciiLetterOrDigit(c)) { separator = builder.Length != 0; continue; }
            if (separator) builder.Append('-');
            builder.Append(c);
            separator = false;
        }
        return builder.Length == 0 ? "grant" : builder.ToString();
    }
    private string RoleName(string role) => role switch { "owner" => "Owner", "admin" => "Admin", "member" => "Member", _ => roles.Values.FirstOrDefault(r => r.Slug == role)?.Name ?? role };
    private static HttpResponseMessage FieldError(string key, string message) => Problem(400, message, new() { ["fieldErrors"] = new JsonObject { [key] = message } });
    private HttpResponseMessage ResourceGrants(Token<App, Person> token, Uri url)
    {
        if (token.User != null) return Problem(403, "Use the application credential to read resource grants.", new() { ["reason"] = "user_token" });
        if (!token.Client.ReadGrants || token.Scope?.Tokens.Contains(ReadOrganizations, StringComparer.Ordinal) != true) return Problem(404, "Not found");
        var args = url.Query.TrimStart('?');
        var type = First(args, "type");
        var id = First(args, "id");
        if (type is not { Length: > 0 and <= 64 } || id is not { Length: > 0 and <= 255 } || id.Any(c => c < ' ' || c == 127)) return FieldError("resource", "Expected a resource type and identifier.");
        if (!types.Contains(type)) return FieldError("type", "Unknown resource type.");
        var rows = new JsonArray();
        foreach (var grant in grants.Where(g => g.Resource.Type == type && g.Resource.Id == id).OrderBy(g => RoleName(g.Role), StringComparer.InvariantCulture))
        {
            var name = grant.Organization ? organizations[grant.Subject].Name : people[grant.Subject].Username ?? grant.Subject;
            rows.Add((JsonNode)new JsonObject
            {
                ["id"] = grant.GrantId,
                ["subjectType"] = grant.Organization ? "organization" : "user",
                ["subjectId"] = grant.Subject,
                ["subjectRole"] = null,
                ["subjectName"] = name,
                ["subjectActive"] = true,
                ["roleId"] = grant.RoleId,
                ["builtInRole"] = grant.RoleId == null ? grant.Role : null,
                ["roleSlug"] = grant.Role,
                ["roleName"] = RoleName(grant.Role)
            });
        }
        return Json(new() { ["resource"] = new JsonObject { ["type"] = type, ["id"] = id }, ["grants"] = rows });
    }
}
