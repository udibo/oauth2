using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

/// <summary>Explicit registration for a test application. Use only test credentials.</summary>
/// <example><code>
/// static void Register(FakeTenant tenant, FakeTenantClientOptions options) =&gt;
///     tenant.RegisterClient(options);
/// </code></example>
public sealed class FakeTenantClientOptions
{
    /// <summary>Stable test application identifier.</summary>
    public required string Id { get; init; }
    /// <summary>Credential for confidential clients. Leave absent for public clients.</summary>
    public Secret? Secret { get; init; }
    /// <summary>Exact registered web callback addresses.</summary>
    public IReadOnlyList<Uri> RedirectUris { get; init; } = [];
    /// <summary>Enabled grants. Defaults to the code and refresh flows.</summary>
    public IReadOnlyCollection<GrantType> Grants { get; init; } = [GrantType.AuthorizationCode, GrantType.RefreshToken];
    /// <summary>Explicit scope allowlist required for client credentials.</summary>
    public IReadOnlyCollection<string>? MachineScopes { get; init; }
    /// <summary>Allow a machine credential with organization read scope to list grants.</summary>
    public bool ReadResourceGrants { get; init; }
    /// <summary>Opaque by default. Signed JWTs use the issuer's published signing key.</summary>
    public AccessTokenFormat AccessTokenFormat { get; init; } = AccessTokenFormat.Opaque;
    /// <summary>Audience for JWTs. Defaults to the application identifier.</summary>
    public string? Audience { get; init; }
    /// <summary>Allow application credentials to survive the end of the login session.</summary>
    public bool ThirdParty { get; init; }
}

public sealed partial class FakeTenant
{
    private readonly SigningKeys keys = new([SigningKey.Generate()]);
    private readonly HashSet<string> registrations = new(StringComparer.Ordinal);
    // Issuance and access to the fixture dictionaries are serialized by gate.
    private string? issuingOrganization;

    /// <summary>Seed a test application before sending requests. Duplicate identifiers are refused.</summary>
    public FakeTenantClient RegisterClient(FakeTenantClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Id);
        ArgumentNullException.ThrowIfNull(options.Grants);
        ArgumentNullException.ThrowIfNull(options.RedirectUris);
        var grants = options.Grants.ToHashSet();
        if (grants.Any(g => g != GrantType.AuthorizationCode && g != GrantType.RefreshToken && g != GrantType.ClientCredentials) ||
            grants.Contains(GrantType.ClientCredentials) && options.MachineScopes == null ||
            options.AccessTokenFormat is not (AccessTokenFormat.Opaque or AccessTokenFormat.Jwt) || options.Audience is "")
            throw new ArgumentException("Invalid grant, machine scope or token configuration.", nameof(options));
        var redirects = options.RedirectUris.ToArray();
        if (redirects.Any(uri => uri == null || !EndpointHttp.Safe(uri, false)))
            throw new ArgumentException("Expected web callback addresses.", nameof(options));
        var app = new App(options.Id, grants, redirects.Select(uri => uri.OriginalString).ToArray(),
            options.MachineScopes?.ToHashSet(StringComparer.Ordinal), options.ReadResourceGrants,
            options.AccessTokenFormat, options.Audience, options.ThirdParty);
        if (registrations.Contains(options.Id)) throw new ArgumentException("Duplicate client identifier.", nameof(options));
        server.Clients.Register(app, options.Secret);
        registrations.Add(options.Id);
        foreach (var uri in redirects) redirectOrigins.Add(uri.GetLeftPart(UriPartial.Authority));
        return new(options.Id, options.Secret);
    }

    private sealed class TenantGenerator(FakeTenant tenant) : ITokenGenerator<App, Person>
    {
        private readonly OpaqueTokenGenerator<App, Person> opaque = new();

        public Task<Secret> GenerateRefreshTokenAsync(RefreshTokenRequest<App, Person> request, CancellationToken cancellationToken = default)
            => opaque.GenerateRefreshTokenAsync(request, cancellationToken);

        public Task<Secret> GenerateAccessTokenAsync(AccessTokenRequest<App, Person> request, CancellationToken cancellationToken = default)
        {
            if (request.Client.AccessTokenFormat == AccessTokenFormat.Opaque)
                return opaque.GenerateAccessTokenAsync(request, cancellationToken);
            var generator = new JwtTokenGenerator<App, Person>(new()
            {
                Issuer = tenant.Issuer,
                Clock = tenant.clock,
                SigningKeys = tenant.keys,
                Audience = request.Client.Audience ?? request.Client.Id,
                UserClaimsAsync = (person, _, _, _, _) =>
                {
                    var claims = tenant.Claims(person, tenant.issuingOrganization);
                    claims["username"] = person.Username ?? person.Id;
                    return Task.FromResult(claims);
                }
            });
            return generator.GenerateAccessTokenAsync(request, cancellationToken);
        }
    }
}
