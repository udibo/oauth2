using System.Collections.Frozen;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Controls authentication for one protected API.</summary>
/// <example><code>
/// static ResourceServerOptions Configure() =&gt; new() { Realm = "Notes" };
/// </code></example>
public sealed class ResourceServerOptions
{
    /// <summary>Printable ASCII realm advertised in authentication challenges.</summary>
    public string Realm { get; init; } = ProtocolDefaults.Realm;
    /// <summary>Checks expiration against this clock.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Expiration tolerance. Defaults to zero.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(ProtocolDefaults.ResourceServerClockSkew);
    /// <summary>Maximum form bytes inspected for an access token.</summary>
    public int MaxTokenBodyBytes { get; init; } = ProtocolDefaults.MaxTokenBodyBytes;
    /// <summary>Overrides containment for nonempty scopes. Arguments are granted and required, in that order.</summary>
    public Func<Scope, Scope, bool>? ScopeSatisfies { get; init; }
    /// <summary>Verifier and replay policy for proof-bound tokens. Enabling proof verification always refuses bound credentials as Bearer.</summary>
    public DpopVerifier? ProofVerifier { get; init; }
    /// <summary>Disables sender constraint enforcement for legacy readers without a proof verifier. This allows stolen bound tokens to be replayed.</summary>
    public bool AcceptBoundTokensAsBearer { get; init; }
    /// <summary>Trusted externally visible origin for DPoP. Required with ProofVerifier for static readers. Never infer it from untrusted headers.</summary>
    public Uri? PublicOrigin { get; init; }
    /// <summary>Respond with RFC 9457 Problem Details instead of OAuth JSON.</summary>
    public bool UseProblemDetails { get; init; }
}

/// <summary>Authorization requirements. All supplied conditions must hold.</summary>
/// <example><code>
/// static Task&lt;AuthenticatedContext&lt;IClient, IUser&gt;&gt; ReadAsync(ResourceServer&lt;IClient, IUser&gt; api, HttpRequestMessage request) =&gt;
///     api.AuthenticateAsync(request, new RequireConditions { Scope = Scope.Parse("notes:read") });
/// </code></example>
public sealed class RequireConditions
{
    private static System.Collections.ObjectModel.ReadOnlyCollection<string> Copy(IReadOnlyCollection<string> source)
    {
        ArgumentNullException.ThrowIfNull(source);
        var values = source.ToArray();
        if (values.Any(string.IsNullOrEmpty)) throw new ArgumentException("Requirements must be nonempty.", nameof(source));
        return Array.AsReadOnly(values);
    }
    /// <summary>Require an active organization, regardless of ID.</summary>
    public bool RequireOrganization { get; init; }
    /// <summary>Require this exact active organization slug.</summary>
    public string? OrganizationSlug { get; init; }
    /// <summary>Required OAuth scopes.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Required global roles.</summary>
    public IReadOnlyCollection<string> Roles { get; init => field = Copy(value); } = [];
    /// <summary>Required permissions.</summary>
    public IReadOnlyCollection<string> Permissions { get; init => field = Copy(value); } = [];
    /// <summary>Require membership in this organization by exact ID.</summary>
    public string? OrganizationId { get; init; }
    /// <summary>Required roles in the active organization.</summary>
    public IReadOnlyCollection<string> OrganizationRoles { get; init => field = Copy(value); } = [];
}

/// <summary>Authenticated credential and immutable authorization data.</summary>
/// <example><code>
/// static Task&lt;AuthenticatedContext&lt;IClient, IUser&gt;&gt; ReadAsync(ResourceServer&lt;IClient, IUser&gt; api, HttpRequestMessage request) =&gt;
///     api.AuthenticateAsync(request, new RequireConditions { Scope = Scope.Parse("notes:read") });
/// </code></example>
public sealed class AuthenticatedContext<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    internal AuthenticatedContext(Token<TClient, TUser> token)
    {
        Token = token;
        Authorization = new Authorization(token.Claims, token.Scope);
    }
    /// <summary>Authorization information extracted from verified claims.</summary>
    public Authorization Authorization { get; }
    /// <summary>Verified access token.</summary>
    public Token<TClient, TUser> Token { get; }
    /// <summary>Authenticated client.</summary>
    public TClient Client => Token.Client;
    /// <summary>Resource owner, if present.</summary>
    public TUser? User => Token.User;
    /// <summary>Granted scopes.</summary>
    public Scope? Scope => Token.Scope;
}

#pragma warning disable CA1034 // Qualify each case with its parent, as for the store results.
/// <summary>The first unsatisfied authorization condition, excluding scope.</summary>
/// <example><code>
/// static bool MissingRole(AuthorizationFailure failure) =&gt;
///     failure is AuthorizationFailure.Role or AuthorizationFailure.OrganizationRole;
/// </code></example>
public abstract record AuthorizationFailure
{
    private AuthorizationFailure() { }

    /// <summary>The request requires an active organization.</summary>
    /// <example><code>
    /// static bool MissingOrganization(AuthorizationFailure failure) =&gt;
    ///     failure is AuthorizationFailure.Organization;
    /// </code></example>
    public sealed record Organization : AuthorizationFailure;
    /// <summary>The active organization must have the given identifier.</summary>
    /// <param name="Id">Organization identifier required by policy.</param>
    /// <example><code>
    /// static bool MissingOrganizationId(AuthorizationFailure failure) =&gt;
    ///     failure is AuthorizationFailure.OrganizationId;
    /// </code></example>
    public sealed record OrganizationId(string Id) : AuthorizationFailure;
    /// <summary>The active organization must have the given slug.</summary>
    /// <param name="Slug">Organization slug required by policy.</param>
    /// <example><code>
    /// static bool MissingOrganizationSlug(AuthorizationFailure failure) =&gt;
    ///     failure is AuthorizationFailure.OrganizationSlug;
    /// </code></example>
    public sealed record OrganizationSlug(string Slug) : AuthorizationFailure;
    /// <summary>The subject lacks an issuer-wide role.</summary>
    /// <param name="Name">Role required by policy.</param>
    /// <example><code>
    /// static bool MissingRole(AuthorizationFailure failure) =&gt;
    ///     failure is AuthorizationFailure.Role;
    /// </code></example>
    public sealed record Role(string Name) : AuthorizationFailure;
    /// <summary>The subject lacks a role in the active organization.</summary>
    /// <param name="Name">Organization role required by policy.</param>
    /// <example><code>
    /// static bool MissingOrganizationRole(AuthorizationFailure failure) =&gt;
    ///     failure is AuthorizationFailure.OrganizationRole;
    /// </code></example>
    public sealed record OrganizationRole(string Name) : AuthorizationFailure;
    /// <summary>The subject lacks a permission.</summary>
    /// <param name="Name">Permission required by policy.</param>
    /// <example><code>
    /// static bool MissingPermissionRequired(AuthorizationFailure failure) =&gt;
    ///     failure is AuthorizationFailure.PermissionRequired;
    /// </code></example>
    public sealed record PermissionRequired(string Name) : AuthorizationFailure;
}
#pragma warning restore CA1034

/// <summary>Immutable scopes and permissions from a previously authenticated credential.</summary>
/// <example><code>
/// static bool CanRead(Authorization access) =&gt; access.HasScope(Scope.Parse("notes:read"));
/// </code></example>
public sealed class Authorization
{
    /// <summary>Builds an immutable authorization from verified, application-specific claims.
    /// Supply the active organization identifier when providing its slug or roles.</summary>
    public static Authorization FromValues(Scope? scope = null, IEnumerable<string>? roles = null,
        IEnumerable<string>? permissions = null, string? organizationId = null, string? organizationSlug = null,
        IEnumerable<string>? organizationRoles = null) =>
        new(scope, roles, permissions, organizationId, organizationSlug, organizationRoles);

    private Authorization(Scope? scope, IEnumerable<string>? roles, IEnumerable<string>? permissions,
        string? organizationId, string? organizationSlug, IEnumerable<string>? organizationRoles)
    {
        if (organizationId == null && (organizationSlug != null || organizationRoles != null))
            throw new ArgumentException("An active organization requires an identifier.", nameof(organizationId));
        Scope = scope;
        Roles = Snapshot(roles);
        Permissions = Snapshot(permissions);
        OrganizationId = organizationId;
        OrganizationSlug = organizationSlug;
        OrganizationRoles = Snapshot(organizationRoles);
    }

    private static FrozenSet<string> Snapshot(IEnumerable<string>? values) =>
        values?.ToFrozenSet(StringComparer.Ordinal) ?? FrozenSet<string>.Empty;

    /// <summary>Extracts case-sensitive claim names. Authenticate the credential before calling this constructor.</summary>
    public Authorization(JsonObject? claims, Scope? scope = null)
    {
        if (claims?.Options?.PropertyNameCaseInsensitive == true) throw new ArgumentException("Case-sensitive claims required.", nameof(claims));
        Scope = scope;
        static string? Text(JsonNode? value) => value is JsonValue node && node.TryGetValue<string>(out var text) ? text : null;
        static FrozenSet<string> Strings(JsonNode? value) => value is JsonArray array ?
            array.Select(Text).OfType<string>().ToFrozenSet(StringComparer.Ordinal) : FrozenSet<string>.Empty;
        Roles = Strings(claims?["roles"]);
        Permissions = Strings(claims?["permissions"]);
        OrganizationId = Text(claims?["org_id"]);
        OrganizationSlug = OrganizationId == null ? null : Text(claims?["org_slug"]);
        OrganizationRoles = OrganizationId == null ? FrozenSet<string>.Empty : Strings(claims?["org_roles"]);
    }
    /// <summary>Scope of the authenticated credential.</summary>
    public Scope? Scope { get; }
    /// <summary>Checks every required scope token. An unknown grant never satisfies this check.</summary>
    public bool HasScope(Scope required)
    {
        ArgumentNullException.ThrowIfNull(required);
        return Scope?.Contains(required) == true;
    }

    /// <summary>Checks whether the credential names an active organization.</summary>
    public bool InOrganization() => OrganizationId != null;

    /// <summary>Checks an organization identifier. A missing identifier never matches.</summary>
    public bool InOrganization(string id) => OrganizationId != null && OrganizationId == id;

    /// <summary>Checks an organization slug. A missing slug never matches.</summary>
    public bool InOrganizationBySlug(string slug) => OrganizationSlug != null && OrganizationSlug == slug;

    /// <summary>Returns the first unmet organization, role or permission condition, or null.
    /// The resource server checks scope separately to preserve the OAuth challenge.</summary>
    public AuthorizationFailure? Unmet(RequireConditions conditions)
    {
        ArgumentNullException.ThrowIfNull(conditions);
        if (conditions.RequireOrganization && !InOrganization()) return new AuthorizationFailure.Organization();
        if (conditions.OrganizationId is { } id && !InOrganization(id)) return new AuthorizationFailure.OrganizationId(id);
        if (conditions.OrganizationSlug is { } slug && !InOrganizationBySlug(slug)) return new AuthorizationFailure.OrganizationSlug(slug);
        foreach (var name in conditions.Roles)
            if (!HasRole(name)) return new AuthorizationFailure.Role(name);
        foreach (var name in conditions.OrganizationRoles)
            if (!HasOrganizationRole(name)) return new AuthorizationFailure.OrganizationRole(name);
        foreach (var name in conditions.Permissions)
            if (!Can(name)) return new AuthorizationFailure.PermissionRequired(name);
        return null;
    }

    /// <summary>Checks an effective permission, including permissions granted in the active organization.</summary>
    public bool Can(string permission) => Permissions.Contains(permission);
    /// <summary>Checks an issuer-wide role.</summary>
    public bool HasRole(string role) => Roles.Contains(role);
    /// <summary>Checks a role within the active organization.</summary>
    public bool HasOrganizationRole(string role) => OrganizationRoles.Contains(role);
    /// <summary>Global role names.</summary>
    public IReadOnlySet<string> Roles { get; }
    /// <summary>Explicit permission names.</summary>
    public IReadOnlySet<string> Permissions { get; }
    /// <summary>Active organization ID.</summary>
    public string? OrganizationId { get; }
    /// <summary>Active organization slug.</summary>
    public string? OrganizationSlug { get; }
    /// <summary>Roles in the active organization.</summary>
    public IReadOnlySet<string> OrganizationRoles { get; }
}

/// <summary>Trusted reader and public origin selected for one request.</summary>
/// <example><code>
/// static ResourceServices&lt;IClient, IUser&gt; Services(ITokenReader&lt;IClient, IUser&gt; reader) =&gt;
///     new(reader, new Uri("https://api.example"));
/// </code></example>
public sealed record ResourceServices<TClient, TUser>(ITokenReader<TClient, TUser> Reader, Uri? PublicOrigin = null) where TClient : class, IClient where TUser : class, IUser { internal Uri? ProofTarget { get; init; } }

/// <summary>Authenticates Bearer and proof-bound tokens using the application's reader.</summary>
/// <example>Use Udibo.OAuth2.Testing for the in-memory fixture.
/// <code run="true">
/// var issuer = new MemoryAuthorizationServer&lt;IClient, IUser&gt;(new());
/// var api = new ResourceServer&lt;IClient, IUser&gt;(issuer.Tokens);
/// using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.example.org/notes");
/// try
/// {
///     await api.AuthenticateAsync(request, new() { Scope = Scope.Parse("notes:read") });
///     throw new InvalidOperationException("Anonymous access unexpectedly succeeded.");
/// }
/// catch (OAuth2Exception failure)
/// {
///     using var response = api.CreateErrorResponse(failure);
///     if (response.StatusCode != System.Net.HttpStatusCode.Unauthorized ||
///         !response.Headers.WwwAuthenticate.Any()) throw new InvalidOperationException();
/// }
/// </code>
/// </example>
public sealed class ResourceServer<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private readonly Func<HttpRequestMessage, CancellationToken, Task<ResourceServices<TClient, TUser>>> resolve = null!;
    private readonly ResourceServerOptions settings;
    private readonly string realm;
    /// <summary>Unescaped realm used to construct the authentication challenge.</summary>
    public string Realm => settings.Realm;
    /// <summary>Clock tolerance applied to token expiry.</summary>
    public TimeSpan ClockSkew => settings.ClockSkew;
    /// <summary>Whether the HTTP boundary emits Problem Details responses.</summary>
    public bool UseProblemDetails => settings.UseProblemDetails;
    /// <summary>Maximum form bytes the HTTP adapter should inspect.</summary>
    public int MaxTokenBodyBytes => settings.MaxTokenBodyBytes;
    /// <summary>Use the supplied reader with default settings.</summary>
    public ResourceServer(ITokenReader<TClient, TUser> reader) : this(reader, null) { }
    /// <summary>Configures a resource server and validates its challenge and proof settings.</summary>
    public ResourceServer(ITokenReader<TClient, TUser> reader, ResourceServerOptions? options) : this(options)
    {
        ArgumentNullException.ThrowIfNull(reader);
        var services = Task.FromResult(new ResourceServices<TClient, TUser>(reader, settings.PublicOrigin));
        resolve = (_, _) => services;
        ValidateOrigin(settings.PublicOrigin);
    }
    /// <summary>Resolves the reader and trusted origin once per credential-bearing request.</summary>

    public ResourceServer(Func<HttpRequestMessage, CancellationToken, Task<ResourceServices<TClient, TUser>>> resolve, ResourceServerOptions? options) : this(options)
    {
        ArgumentNullException.ThrowIfNull(resolve);
        if (settings.PublicOrigin != null) throw new ArgumentException("Supply the origin through the resolver.", nameof(options));
        this.resolve = resolve;
    }
    private ResourceServer(ResourceServerOptions? options)
    {
        settings = options ?? new();
        ArgumentNullException.ThrowIfNull(settings.Clock);
        if (settings.Realm == null || settings.Realm.Any(c => c is < ' ' or > '~') || settings.ClockSkew < TimeSpan.Zero || settings.MaxTokenBodyBytes < 1)
            throw new ArgumentException("Invalid resource limits or realm.", nameof(options));
        realm = settings.Realm.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
    }

    private void ValidateOrigin(Uri? origin)
    {
        if (settings.ProofVerifier != null && (origin == null || !EndpointHttp.Safe(origin, false) || origin.Query.Length != 0 || origin.AbsolutePath != "/"))
            throw new ArgumentException("A trusted public origin is required for DPoP.", nameof(origin));
    }

    private static OAuth2Exception Refuse(ErrorCode code, string message) => new(code, new() { Message = message });

    private async Task<(Secret Token, bool Proof)?> ReadAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Headers.NonValidated.TryGetValues("Authorization", out var headers))
        {
            if (headers.Count != 1) throw Refuse(ErrorCode.InvalidToken, "invalid access token");
            var line = headers.First().Trim(' ');
            int split = line.IndexOf(' ', StringComparison.Ordinal);
            if (split > 0)
            {
                var scheme = line[..split];
                var token = line[(split + 1)..].TrimStart(' ');
                var data = token.TrimEnd('=');
                if (data.Length > 0 && data.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~' or '+' or '/'))
                {
                    if (scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase)) return (new Secret(token), false);
                    if (settings.ProofVerifier != null && scheme.Equals("DPoP", StringComparison.OrdinalIgnoreCase)) return (new Secret(token), true);
                }
            }
        }
        if (request.Method == HttpMethod.Post && request.Content is { } content &&
            string.Equals(content.Headers.ContentType?.MediaType, "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                if (content.Headers.ContentLength > MaxTokenBodyBytes) return null;
                await content.LoadIntoBufferAsync(settings.MaxTokenBodyBytes, cancellationToken).ConfigureAwait(false);
                var bytes = await content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
                if (bytes.Length <= settings.MaxTokenBodyBytes && ProtocolText.DecodeForm(bytes).Where(p => p.Key == "access_token").ToArray() is [var field] &&
                    field.Value.Length > 0 && field.Value != Secret.Placeholder) return (new Secret(field.Value), false);
            }
            catch (Exception e) when (e is HttpRequestException or IOException or FormatException or DecoderFallbackException)
            { cancellationToken.ThrowIfCancellationRequested(); }
        }
        return null;
    }

    /// <summary>Extract a presented credential without authenticating it. Duplicate Authorization headers raise invalid_token.
    /// Repeated form credentials return null. Use AuthenticateAsync to authorize a request.</summary>
    public async Task<Secret?> GetAccessTokenAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var presented = await ReadAsync(request, cancellationToken).ConfigureAwait(false);
        return presented?.Token;
    }

    /// <summary>Check a credential against a specific reader and apply expiry. This lookup does not check sender proofs or permissions.
    /// Call AuthenticateAsync when accepting credentials from an HTTP request.</summary>
    public async Task<Token<TClient, TUser>> GetTokenAsync(Secret accessToken, ResourceServices<TClient, TUser> services,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(services.Reader);
        cancellationToken.ThrowIfCancellationRequested();
        var presented = accessToken.Expose();
        if (presented.Length == 0) throw Refuse(ErrorCode.InvalidToken, "invalid access token");
        var token = await services.Reader.GetTokenAsync(presented, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (token == null || !token.AccessToken.MatchesPresented(presented)) throw Refuse(ErrorCode.InvalidToken, "invalid access token");
        if (Expiry.IsExpired(settings.Clock, token.AccessTokenExpiresAt, settings.ClockSkew)) throw Refuse(ErrorCode.InvalidToken, "access token has expired");
        return token;
    }

    /// <summary>Authenticates a request, then checks every supplied authorization condition. Translate exceptions only at the HTTP boundary.</summary>
    public async Task<AuthenticatedContext<TClient, TUser>> AuthenticateAsync(HttpRequestMessage request, RequireConditions? conditions = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var presented = await ReadAsync(request, cancellationToken).ConfigureAwait(false) ?? throw Refuse(ErrorCode.AccessDenied, "authentication required");
        var services = await resolve(request, cancellationToken).ConfigureAwait(false);
        ValidateOrigin(services.PublicOrigin);
        var token = await GetTokenAsync(presented.Token, services, cancellationToken).ConfigureAwait(false);
        if (presented.Proof)
        {
            if (token.Confirmation == null) throw Refuse(ErrorCode.InvalidToken, "token is not DPoP-bound");
            if (request.RequestUri is not { IsAbsoluteUri: true } uri) throw new InvalidOperationException("Missing absolute resource URI.");
            var target = services.ProofTarget ?? new Uri(services.PublicOrigin!.GetLeftPart(UriPartial.Authority) + uri.AbsolutePath);
            try
            {
                await settings.ProofVerifier!.VerifyAsync(request, new(request.Method, target) { Binding = token.Confirmation, AccessToken = presented.Token }, cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (OAuth2Exception error) when (error.Code == ErrorCode.InvalidDPoPProof || error.Code == ErrorCode.UseDPoPNonce)
            {
                throw new OAuth2Exception(error.Code, new() { Message = error.Detail, Headers = error.Headers, UnauthorizedProof = true });
            }
        }
        else if (token.Confirmation != null && (settings.ProofVerifier != null || !settings.AcceptBoundTokensAsBearer)) throw Refuse(ErrorCode.InvalidToken, "DPoP-bound token presented as bearer");
        cancellationToken.ThrowIfCancellationRequested();
        var context = new AuthenticatedContext<TClient, TUser>(token);
        if (conditions != null) AssertAuthorized(context, conditions);
        return context;
    }

    /// <summary>Tests a scope requirement, calling the custom predicate only for nonempty grants and requirements.</summary>
    public bool ScopeSatisfies(Scope? granted, Scope required)
    {
        ArgumentNullException.ThrowIfNull(required);
        return required.Tokens.Count == 0 || granted is { Tokens.Count: > 0 } && (settings.ScopeSatisfies?.Invoke(granted, required) ?? granted.Contains(required));
    }

    /// <summary>Check an authenticated request using the resource server's scope predicate.</summary>
    public bool HasScope(AuthenticatedContext<TClient, TUser> context, Scope required)
    {
        ArgumentNullException.ThrowIfNull(context);
        return ScopeSatisfies(context.Scope, required);
    }

    /// <summary>Require the supplied scope and include it in the insufficient-scope challenge on refusal.</summary>
    public void AssertScope(Scope? granted, Scope required)
    {
        if (!ScopeSatisfies(granted, required))
            throw new OAuth2Exception(ErrorCode.InsufficientScope, new() { Message = "insufficient scope", Extensions = new() { ["requiredScope"] = required.ToString() } });
    }

    /// <summary>Throws a local 403 error when any authorization condition is unmet.</summary>
    public void AssertAuthorized(AuthenticatedContext<TClient, TUser> context, RequireConditions conditions)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(conditions);
        if (conditions.Scope is { } required) AssertScope(context.Scope, required);
        if (context.Authorization.Unmet(conditions) is not { } unmet) return;
        throw Refuse(ErrorCode.InsufficientPermissions, unmet switch
        {
            AuthorizationFailure.Organization => "requires organization: an active organization",
            AuthorizationFailure.OrganizationId id => "requires organization: " + id.Id,
            AuthorizationFailure.OrganizationSlug slug => "requires organization: slug " + slug.Slug,
            AuthorizationFailure.Role role => "requires role: " + role.Name,
            AuthorizationFailure.OrganizationRole role => "requires organization role: " + role.Name,
            AuthorizationFailure.PermissionRequired permission => "requires permission: " + permission.Name,
            _ => throw new InvalidOperationException()
        });
    }

    /// <summary>Builds the RFC 6750 and optional RFC 9449 challenges.</summary>
    public string BuildWwwAuthenticate(OAuth2Exception? error = null, Scope? required = null)
    {
        var code = error?.Code;
        string details = "";
        if (error != null)
        {
            var text = new StringBuilder();
            foreach (var rune in error.Detail.EnumerateRunes())
                if (rune.Value >= 32 && rune.Value != 127) text.Append(rune.Value switch { 34 => '\'', 92 or > 126 => '?', _ => (char)rune.Value });
            details = $", error=\"{code}\"";
            if (text.Length > 0) details += $", error_description=\"{text}\"";
            if (required == null && code == ErrorCode.InsufficientScope && error.Extensions["requiredScope"] is JsonValue v && v.TryGetValue<string>(out var scope))
                try { required = Scope.Parse(scope); } catch (FormatException) { required = null; }
        }
        var suffix = required is { Tokens.Count: > 0 } ? $", scope=\"{required}\"" : "";
        bool common = code == ErrorCode.InvalidRequest || code == ErrorCode.InvalidToken || code == ErrorCode.InsufficientScope;
        var bearer = $"Bearer realm=\"{realm}\"" + (common ? details : "") + suffix;
        if (settings.ProofVerifier == null) return bearer;
        return bearer + $", DPoP realm=\"{realm}\", algs=\"{DpopKey.Algorithm}\"" + (common || code == ErrorCode.InvalidDPoPProof || code == ErrorCode.UseDPoPNonce ? details : "") + suffix;
    }

    /// <summary>Maps a caught authentication failure to the configured response, propagating request cancellation.</summary>
    public HttpResponseMessage CreateErrorResponse(Exception exception, CancellationToken cancellationToken = default)
    {
        var error = OAuth2Exception.FromException(exception, cancellationToken);
        var response = settings.UseProblemDetails ? error.ToResponse() : error.ToOAuth2Response();
        if (error.Status is 401 or 403)
        {
            response.Headers.Remove("WWW-Authenticate");
            response.Headers.TryAddWithoutValidation("WWW-Authenticate", BuildWwwAuthenticate(error));
        }
        return response;
    }
}
