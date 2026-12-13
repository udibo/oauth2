using System.Collections.Frozen;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>A specific resource whose permissions should be checked.</summary>
/// <example><code>
/// static CheckResource Organization(string id) =&gt; new("organization", id);
/// </code></example>
public sealed record CheckResource
{
    /// <summary>Identify a resource by nonempty type and identifier.</summary>
    public CheckResource(string type, string id)
    {
        ArgumentException.ThrowIfNullOrEmpty(type);
        ArgumentException.ThrowIfNullOrEmpty(id);
        PermissionChecker.ValidateText(type);
        PermissionChecker.ValidateText(id);
        Type = type;
        Id = id;
    }
    /// <summary>Resource kind, for example organization.</summary>
    public string Type { get; }
    /// <summary>Identifier within this resource kind.</summary>
    public string Id { get; }
}

/// <summary>Validated permission decisions for one subject and resource.</summary>
/// <example><code>
/// static bool CanEdit(CheckPermissionsResult answer) =&gt; answer.Allowed("posts:write");
/// </code></example>
public sealed class CheckPermissionsResult
{
    internal CheckPermissionsResult(string subject, CheckResource? resource, Dictionary<string, bool> results)
    {
        Subject = subject;
        Resource = resource;
        Results = results.ToFrozenDictionary(StringComparer.Ordinal);
    }
    /// <summary>Subject named by the permission service.</summary>
    public string Subject { get; }
    /// <summary>The requested resource, or null for a check on the credential alone.</summary>
    public CheckResource? Resource { get; }
    /// <summary>Exactly the decisions requested, with ordinal keys.</summary>
    public IReadOnlyDictionary<string, bool> Results { get; }
    /// <summary>True only for an explicitly granted permission.</summary>
    public bool Allowed(string permission) => Results.GetValueOrDefault(permission);
}

/// <summary>Network and timeout settings for one trusted check endpoint.</summary>
/// <example><code>
/// static CheckPermissionsOptions Configure() =&gt; new() { Endpoint = new("https://login.example/api/check") };
/// </code></example>
public sealed record CheckPermissionsOptions
{
    /// <summary>HTTPS URL of the permission endpoint.</summary>
    public required Uri Endpoint { get; init; }
    /// <summary>Dedicated client with automatic redirects and cookies disabled. Defaults to the public network guard.</summary>
    public HttpClient? TrustedHttpClient { get; init; }
    /// <summary>Permit plain HTTP on loopback for development. Supply a trusted client as the public network guard blocks loopback.</summary>
    public bool AllowLoopbackHttp { get; init; }
    /// <summary>Deadline for the complete exchange.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Clock used for the deadline.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
}

/// <summary>Check current permissions with a trusted authorization service.</summary>
/// <example>
/// <code>
/// static async Task&lt;bool&gt; CanEditAsync(Uri endpoint, Secret credential, CancellationToken ct)
/// {
///     var checker = new PermissionChecker(new() { Endpoint = endpoint });
///     var answer = await checker.CheckPermissionsAsync(credential, ["posts:write"],
///         new CheckResource("organization", "org-2"), ct).ConfigureAwait(false);
///     return answer.Allowed("posts:write");
/// }
/// </code>
/// </example>
/// <example>Use Udibo.OAuth2.Testing for the in-memory fixture.
/// <code run="true">
/// using var tenant = new FakeTenant();
/// using var http = tenant.CreateHttpClient();
/// var user = tenant.AddUser([]);
/// var organization = tenant.AddOrganization();
/// tenant.AddMember(organization, user, ["posts:write"]);
/// var access = await tenant.IssueAccessTokenAsync(tenant.Client.Id, user, organization);
/// var checker = new PermissionChecker(new()
/// {
///     Endpoint = new(tenant.Issuer, "/api/check"), TrustedHttpClient = http
/// });
/// var decision = await checker.CheckPermissionsAsync(access, ["posts:write"],
///     new CheckResource("organization", organization));
/// if (!decision.Allowed("posts:write")) throw new UnauthorizedAccessException();
/// </code>
/// </example>
public sealed class PermissionChecker
{
    private static readonly UTF8Encoding Strict = new(false, true);
    internal static void ValidateText(string value) => _ = Strict.GetByteCount(value);
    private readonly Uri endpoint;
    private readonly EndpointHttp transport;
    /// <summary>Validate the endpoint and configure bounded requests.</summary>
    public PermissionChecker(CheckPermissionsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Endpoint);
        ArgumentNullException.ThrowIfNull(options.Clock);
        endpoint = options.Endpoint;
        if (!EndpointHttp.Safe(endpoint, false) || endpoint.Scheme == "http" && (!options.AllowLoopbackHttp || !endpoint.IsLoopback))
            throw new ArgumentException("Expected an HTTPS check endpoint.", nameof(options));
        transport = new(options.TrustedHttpClient ?? EndpointHttp.PublicClient, options.Clock, options.Timeout);
    }
    /// <summary>Check permissions for the exact requested resource. Supply an explicit organization resource for an organization-bound credential. Omit the resource only when the answer names no resource.</summary>
    /// <exception cref="UpstreamOAuth2Exception">An invalid or incomplete answer produces server_error.
    /// Transport failures and 5xx responses produce temporarily_unavailable.</exception>
    public async Task<CheckPermissionsResult> CheckPermissionsAsync(Secret accessToken, IEnumerable<string> permissions, CheckResource? resource = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        ArgumentNullException.ThrowIfNull(permissions);
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentException.ThrowIfNullOrEmpty(accessToken.Expose());
        var names = permissions.ToArray();
        if (names.Length == 0 || names.Any(string.IsNullOrEmpty)) throw new ArgumentException("Expected nonempty permissions.", nameof(permissions));
        var list = new JsonArray();
        foreach (var name in names) { ValidateText(name); list.Add((JsonNode?)name); }
        var body = new JsonObject { ["permissions"] = list };
        if (resource != null) body["resource"] = new JsonObject { ["type"] = resource.Type, ["id"] = resource.Id };
        var authorization = new AuthenticationHeaderValue("Bearer", accessToken.Expose());
        HttpRequestMessage Create(Uri uri) => new(HttpMethod.Post, uri)
        {
            Headers = { Authorization = authorization, Accept = { new("application/json") } },
            Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json")
        };
        var answer = await transport.JsonAsync(Create, endpoint, false, 65536, cancellationToken, EndpointHttp.CheckResourceStatus).ConfigureAwait(false);
        static UpstreamOAuth2Exception Invalid() => EndpointHttp.Invalid("Invalid permission check answer.");
        static string? Field(JsonElement o, string key) => o.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        if (Field(answer, "subject") is not { Length: > 0 } subject) throw Invalid();
        answer.TryGetProperty("resource", out var echo);
        if (resource == null ? echo.ValueKind is not (JsonValueKind.Null or JsonValueKind.Undefined) :
            echo.ValueKind != JsonValueKind.Object || Field(echo, "type") != resource.Type || Field(echo, "id") != resource.Id) throw Invalid();
        if (!answer.TryGetProperty("results", out var results) || results.ValueKind != JsonValueKind.Object) throw Invalid();
        var decisions = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var name in names)
        {
            if (!results.TryGetProperty(name, out var decision) || decision.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid();
            decisions[name] = decision.GetBoolean();
        }
        return new(subject, resource, decisions);
    }
}
