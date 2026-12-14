using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

/// <summary>Credentials returned to a test application. Store only in a test fixture.</summary>
/// <param name="Id">Application identifier.</param>
/// <param name="Secret">Wrapped client credential for confidential clients.</param>
/// <example><code>
/// static string ClientId(FakeTenantClient registration) =&gt; registration.Id;
/// </code></example>
public sealed record FakeTenantClient(string Id, Secret? Secret)
{
    /// <inheritdoc/>
    public override string ToString() => Id;
}

/// <summary>Credentials from one completed browser authorization.</summary>
/// <param name="AccessToken">Resource credential.</param>
/// <param name="RefreshToken">Rotation credential.</param>
/// <example><code>
/// static Secret Access(FakeTenantTokens tokens) =&gt; tokens.AccessToken;
/// </code></example>
public sealed record FakeTenantTokens(Secret AccessToken, Secret RefreshToken)
{
    /// <inheritdoc/>
    public override string ToString() => nameof(FakeTenantTokens);
}

/// <summary>One isolated test application and its identity provider. Finish seeding before sending requests.</summary>
public sealed partial class FakeTenant : IDisposable
{
    private sealed record App(string Id, IReadOnlySet<GrantType> Grants, IReadOnlyList<string> RedirectUris, HashSet<string>? Scopes = null, bool ReadGrants = false,
        AccessTokenFormat AccessTokenFormat = AccessTokenFormat.Opaque, string? Audience = null, bool ThirdParty = false) : IClient;
    private sealed record Person(string Id, string? Username, HashSet<string> Permissions, string? Email, bool EmailVerified, bool Password) : IUser
    {
        internal Dictionary<string, JsonObject> Accounts { get; } = new(StringComparer.Ordinal);
        internal JsonObject Metadata { get; set; } = new();
    }
    private sealed record Org(string Id, string Slug, string Name, DateTimeOffset Created, DateTimeOffset Updated, JsonObject Metadata)
    {
        internal Dictionary<(string User, string Role), Seat> Seats { get; } = new();
        internal Dictionary<(string User, string Role), string> Assignments { get; } = new();
        internal Dictionary<string, string[]> Roles { get; } = new(StringComparer.Ordinal);
        internal Dictionary<string, HashSet<string>> Members { get; } = new(StringComparer.Ordinal);
    }
    private sealed record Binding(string User, string? Organization, string? Session, bool ThirdParty = false);
    private sealed record Grant(CheckResource Resource, string Subject, bool Organization, string[] Permissions, string Role, string? RoleId) { internal string GrantId { get; } = Id(); }
    private readonly Dictionary<string, Person> people = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Org> organizations = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Binding> credentials = new(StringComparer.Ordinal);
    private readonly HashSet<string> types = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> roleIds = new(StringComparer.Ordinal);
    private readonly List<Grant> grants = [];
    private readonly HashSet<string> removed = new(StringComparer.Ordinal);
    private readonly MemoryAuthorizationServer<App, Person> server;
    private readonly TimeProvider clock;
    private readonly HashSet<string> redirectOrigins = new(StringComparer.Ordinal);
    private static readonly Uri Redirect = new("https://app.example/callback");
    private readonly SemaphoreSlim gate = new(1, 1);
    private static string Id() => Guid.NewGuid().ToString("N");
    private static string Digest(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    /// <summary>The origin used by discovery, token requests and application APIs.</summary>
    public Uri Issuer { get; }
    /// <summary>The preconfigured confidential application used by SignInAsync.</summary>
    public FakeTenantClient Client { get; }

    /// <summary>Build a fresh test issuer with independent keys and stores.</summary>
    public FakeTenant(Uri? issuer = null, TimeProvider? clock = null)
    {
        this.clock = clock ?? TimeProvider.System;
        Issuer = issuer ?? new("https://tenant.example");
        if (!EndpointHttp.Safe(Issuer, false) || Issuer.PathAndQuery != "/") throw new ArgumentException("Expected an issuer origin.", nameof(issuer));

        Uri Endpoint(string name) => new(Issuer, "/api/oauth2/" + name);
        server = new(new()
        {
            Issuer = Issuer,
            Clock = this.clock,
            DeviceCode = false,
            Policy = new TenantPolicy(this.clock),
            SigningKeys = keys,
            Generator = new TenantGenerator(this),
            AuthenticateUserAsync = (request, details, _) =>
            {
                if (request.Options.TryGetValue(RefuseOrganization, out var refused) && refused)
                    throw new OAuth2Exception(ErrorCode.InvalidRequest);
                request.Options.TryGetValue(MemoryAuthorizationServer<App, Person>.Identity, out var person);
                return Task.FromResult(person == null ? null : new LoginResult<Person>(person)
                {
                    Reauthenticated = true,
                    AuthorizedScope = details.RequestedScope,
                    AuthenticationContext = new() { AuthTime = this.clock.GetUtcNow() }
                });
            },
            Endpoints = new() { Authorization = Endpoint("authorize"), Token = Endpoint("token"), Introspection = Endpoint("introspect"), Revocation = Endpoint("revoke"), UserInfo = Endpoint("userinfo"), Jwks = Endpoint("jwks") },
            ScopesSupported = Scope.Parse("openid profile email offline_access identity:organizations:read identity:organizations:write"),
            UserClaimsAsync = (person, scope, _, _) =>
            {
                var claims = new JsonObject();
                if (scope?.Tokens.Contains("profile", StringComparer.Ordinal) == true) claims["preferred_username"] = person.Username ?? person.Id;
                if (person.Email != null && scope?.Tokens.Contains("email", StringComparer.Ordinal) == true)
                {
                    claims["email"] = person.Email;
                    claims["email_verified"] = person.EmailVerified;
                }
                return Task.FromResult(claims);
            },
            CanIntrospectAsync = (app, issued, _) => Task.FromResult(app.Id == issued.Token.Client.Id),
            IntrospectionClaimsAsync = (issued, _) => Task.FromResult(Claims(issued.Token))
        });
        Client = AddClient(Redirect);
    }

    /// <summary>Register a browser application with a single redirect. Public applications receive no secret.</summary>
    public FakeTenantClient AddClient(Uri redirectUri, bool confidential = true)
    {
        ArgumentNullException.ThrowIfNull(redirectUri);
        return RegisterClient(new() { Id = Id(), Secret = confidential ? Secret.RandomToken() : null, RedirectUris = [redirectUri] });
    }

    private string? OrganizationFor(string userId, string? organizationId)
    {
        if (organizationId != null)
        {
            if (Current(userId, organizationId) == null) throw new ArgumentException("Membership required.", nameof(organizationId));
            return organizationId;
        }
        var joined = organizations.Values.Where(o => o.Members.ContainsKey(userId)).Take(2).ToArray();
        return joined.Length == 1 ? joined[0].Id : null;
    }

    /// <summary>Issue a user access credential directly for tests. Defaults to openid scope and selects a
    /// sole membership when the organization is omitted. This creates no browser session or refresh token.</summary>
    public async Task<Secret> IssueAccessTokenAsync(string clientId, string userId, string? organizationId = null, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var app = await server.Clients.GetAsync(clientId, cancellationToken).ConfigureAwait(false) ?? throw new ArgumentException("Unknown client.", nameof(clientId));
            if (!people.TryGetValue(userId, out var person)) throw new ArgumentException("Unknown user.", nameof(userId));
            var binding = new Binding(userId, OrganizationFor(userId, organizationId), null);
            issuingOrganization = binding.Organization;
            var proposed = await Grants.GenerateTokenAsync(server.Policy, server.Generator, new(app, person)
            {
                Scope = scope ?? Scope.Parse("openid")
            }, new() { Clock = clock }, cancellationToken).ConfigureAwait(false);
            var saved = await Grants.SaveIssuedTokenAsync(server.Tokens, proposed, cancellationToken).ConfigureAwait(false);
            var access = saved.Token.AccessToken;
            credentials[Digest(access.Expose())] = binding;
            return access;
        }
        finally { issuingOrganization = null; gate.Release(); }
    }

    /// <summary>Add a person with the specified tenant-wide permissions and return the generated identifier.</summary>
    public string AddUser(IEnumerable<string> permissions, string? username = null, string? email = null, bool emailVerified = true, bool password = true, JsonObject? userMetadata = null)
    {
        ArgumentNullException.ThrowIfNull(permissions);
        var person = new Person(Id(), username, new(permissions, StringComparer.Ordinal), email, emailVerified, password);
        if (userMetadata != null)
        {
            if (!ValidMetadata(userMetadata)) throw new ArgumentException("Invalid user metadata.", nameof(userMetadata));
            person.Metadata = userMetadata.DeepClone().AsObject();
        }
        server.Users.Register(person, username ?? person.Id, Pkce.GenerateVerifier());
        people.Add(person.Id, person);
        return person.Id;
    }

    /// <summary>Create an empty organization and return its identifier.</summary>
    public string AddOrganization(string? slug = null, string? name = null)
    {
        var id = Id();
        var now = clock.GetUtcNow();
        organizations.Add(id, new(id, slug ?? "org-" + id, name ?? "Organization " + id, now, now, new()));
        return id;
    }

    /// <summary>Grant membership with organization-specific permissions.</summary>
    public void AddMember(string organizationId, string userId, IEnumerable<string> permissions, IEnumerable<string>? roles = null)
    {
        ArgumentNullException.ThrowIfNull(permissions);
        var assigned = roles?.ToArray() ?? ["member"];
        organizations[organizationId].Members[people[userId].Id] = new(permissions, StringComparer.Ordinal);
        var org = organizations[organizationId];
        org.Roles[userId] = assigned;
        foreach (var key in org.Seats.Keys.Where(k => k.User == userId).ToArray()) org.Seats.Remove(key);
        foreach (var role in assigned) org.Seats[(userId, role)] = new(Id(), userId, role, clock.GetUtcNow());
    }

    /// <summary>Make a resource type available before assigning grants.</summary>
    public void RegisterResourceType(string type) { ArgumentException.ThrowIfNullOrEmpty(type); types.Add(type); }

    /// <summary>End membership immediately, including for existing sign-ins.</summary>
    public void RemoveMember(string organizationId, string userId) => EndMembership(organizations[organizationId], userId);

    /// <summary>Remove a permission from the registry, leaving existing assignments intact.</summary>
    public void DeregisterPermission(string key) => removed.Add(key);

    /// <summary>Grant permissions to a person or to all members of an organization on a specific resource.</summary>
    public void GrantResource(CheckResource resource, string subjectId, IEnumerable<string> permissions, bool organization = false)
    {
        ArgumentNullException.ThrowIfNull(resource);
        ArgumentNullException.ThrowIfNull(permissions);
        var id = organization ? organizations[subjectId].Id : people[subjectId].Id;
        RegisterResourceType(resource.Type);
        var list = permissions.ToArray();
        var slug = Slug(list);
        string? roleId = null;
        if (slug is not ("owner" or "admin" or "member") && !roleIds.TryGetValue(slug, out roleId)) roleIds.Add(slug, roleId = Id());
        grants.Add(new(resource, id, organization, list, slug, roleId));
    }

    private Org? Current(string user, string? org) => org != null && organizations.TryGetValue(org, out var found) && found.Members.ContainsKey(user) ? found : null;
    private HashSet<string> Permissions(Person user, Org? org)
    {
        var held = new HashSet<string>(user.Permissions, StringComparer.Ordinal);
        if (org != null && org.Members.TryGetValue(user.Id, out var extra))
        {
            held.UnionWith(extra);
            foreach (var role in roles.Values)
                if (org.Assignments.ContainsKey((user.Id, role.Id))) held.UnionWith(role.Permissions);
        }
        held.ExceptWith(removed);
        return held;
    }
    private static JsonArray Strings(IEnumerable<string> values)
    {
        var result = new JsonArray();
        foreach (var value in values) result.Add((JsonNode?)value);
        return result;
    }
    private JsonObject Claims(Token<App, Person> token)
    {
        if (token.User is not { } user) return new() { ["permissions"] = new JsonArray() };
        var binding = credentials.GetValueOrDefault(Digest(token.AccessToken.Expose()));
        var result = Claims(user, binding?.Organization);
        result["username"] = user.Username ?? user.Id;
        return result;
    }
    private JsonObject Claims(Person user, string? organization)
    {
        var org = Current(user.Id, organization);
        var claims = new JsonObject { ["permissions"] = Strings(Permissions(user, org)) };
        if (org != null)
        {
            claims["org_id"] = org.Id;
            claims["org_slug"] = org.Slug;
            claims["org_roles"] = Strings(org.Roles[user.Id]);
        }
        return claims;
    }

    /// <summary>Run discovery, browser approval, PKCE and the token exchange for the selected person.</summary>
    public async Task<FakeTenantTokens> SignInAsync(string userId, string? organizationId = null, bool sameBrowser = false, CancellationToken cancellationToken = default)
    {
        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var person = people[userId];
            var selected = OrganizationFor(userId, organizationId);
            issuingOrganization = selected;

            using var http = server.CreateHttpClient();
            var refresh = new MemoryRefreshTokenStorage();
            var client = new DirectClient(new() { Issuer = Issuer, ClientId = Client.Id, ClientSecret = Client.Secret, RedirectUri = Redirect, Clock = clock, TrustedHttpClient = http, RefreshTokenStorage = refresh });
            var login = await client.LoginAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
            using var browser = await server.AuthorizeAsync(login.Url, person, cancellationToken).ConfigureAwait(false);
            var result = await client.HandleAuthorizationCallbackAsync(browser.Headers.Location!, cancellationToken).ConfigureAwait(false);
            var pair = new FakeTenantTokens(result.Tokens.AccessToken, await refresh.GetAsync(cancellationToken).ConfigureAwait(false) ?? throw new InvalidOperationException("Expected a refresh token."));
            var previous = sameBrowser && browsers.TryGetValue(userId, out var recent) ? sessions.GetValueOrDefault(recent) : null;
            if (previous != null) await EndAsync(previous).ConfigureAwait(false);
            var session = new Login(previous?.Id ?? Id(), userId, previous?.Created ?? clock.GetUtcNow()) { Last = clock.GetUtcNow() };
            sessions.Add(session.Id, session);
            browsers[userId] = session.Id;
            session.Access.Add(pair.AccessToken);
            var binding = new Binding(userId, selected, session.Id);
            credentials[Digest(pair.AccessToken.Expose())] = credentials[Digest(pair.RefreshToken.Expose())] = binding;
            return pair;
        }
        finally { issuingOrganization = null; gate.Release(); }
    }
}
