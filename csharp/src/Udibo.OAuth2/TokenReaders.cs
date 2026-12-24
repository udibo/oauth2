using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Projects authenticated issuer claims onto application types. A null client refuses the token.</summary>
/// <typeparam name="TClient">Application registration type.</typeparam>
/// <typeparam name="TUser">Application user type.</typeparam>
/// <example><code>
/// static ITokenReader&lt;IClient, IUser&gt; Signed(JwksTokenReaderOptions options, AccessTokenMapping&lt;IClient, IUser&gt; mapping) =&gt;
///     new JwksTokenReader&lt;IClient, IUser&gt;(options, mapping);
/// </code></example>
public sealed class AccessTokenMapping<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Resolves a registered client from trusted claims. Enforce application-specific audience rules for introspected tokens here.</summary>
    public required Func<JsonElement, CancellationToken, Task<TClient?>> GetClientAsync { get; init; }
    /// <summary>Optionally resolves a human subject. Return null for machine credentials.</summary>
    public Func<JsonElement, CancellationToken, Task<TUser?>>? GetUserAsync { get; init; }

    private static string? Text(JsonElement value, string name) => value.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String ? field.GetString() : null;
    private static ActorClaim? Actor(JsonElement claims, int depth = 0)
    {
        if (!claims.TryGetProperty("act", out var actor)) return null;
        if (depth >= ActorClaim.MaxDepth || actor.ValueKind != JsonValueKind.Object ||
            Text(actor, "sub") is not { Length: > 0 } sub || Text(actor, "client_id") is not { Length: > 0 } id) throw new FormatException();
        return new(sub, id, Actor(actor, depth + 1));
    }
    internal async Task<Token<TClient, TUser>?> MapAsync(Secret accessToken, JsonElement claims, bool requireBinding, CancellationToken cancellationToken, bool jwt = true, string clientIdClaim = "client_id")
    {
        TokenConfirmation? binding = null;
        if (claims.TryGetProperty("cnf", out var confirmation))
        {
            if (confirmation.ValueKind != JsonValueKind.Object || Text(confirmation, "jkt") is not { Length: > 0 } jkt) return null;
            binding = new(jkt);
        }
        else if (requireBinding) return null;
        DateTimeOffset? expiry = null;
        if (claims.TryGetProperty("exp", out var exp))
        {
            if (exp.ValueKind != JsonValueKind.Number || !exp.TryGetDouble(out var seconds) || !double.IsFinite(seconds) ||
                seconds < -62135596800d || seconds >= 253402300800d) return null;
            expiry = DateTimeOffset.FromUnixTimeMilliseconds((long)Math.Floor(seconds * 1000));
        }
        var scopeText = Text(claims, "scope");
        if (jwt && string.IsNullOrEmpty(scopeText) && claims.TryGetProperty("scp", out var scp))
        {
            if (scp.ValueKind == JsonValueKind.String) scopeText = scp.GetString();
            else if (scp.ValueKind == JsonValueKind.Array && scp.EnumerateArray().All(x => x.ValueKind == JsonValueKind.String))
                scopeText = string.Join(' ', scp.EnumerateArray().Select(x => x.GetString()));
            else return null;
        }
        Scope? scope;
        ActorClaim? actor;
        try
        {
            scope = string.IsNullOrEmpty(scopeText) ? null : Scope.Parse(scopeText);
            actor = Actor(claims);
        }
        catch (FormatException) { return null; }
        var client = await GetClientAsync(claims, cancellationToken).ConfigureAwait(false);
        if (client == null || Text(claims, clientIdClaim) is { } mappedId && mappedId != client.Id || claims.TryGetProperty("client_id", out _) && Text(claims, "client_id") != client.Id) return null;
        var user = GetUserAsync == null ? null : await GetUserAsync(claims, cancellationToken).ConfigureAwait(false);
        if (user != null && (user.Id == client.Id || user.Id != Text(claims, "sub"))) return null;
        return new(accessToken, client, user) { Scope = scope, Actor = actor, Confirmation = binding, AccessTokenExpiresAt = expiry, Claims = JsonNode.Parse(claims.GetRawText())!.AsObject() };
    }
}

internal sealed class AccessTokenTypes
{
    private readonly HashSet<string> values = new(StringComparer.OrdinalIgnoreCase);
    internal static readonly AccessTokenTypes Standard = new(["at+jwt"]);
    internal AccessTokenTypes(IReadOnlyCollection<string> types, bool allowUntyped = false)
    {
        ArgumentNullException.ThrowIfNull(types);
        foreach (var type in types)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(type);
            var normalized = Normalize(type);
            ArgumentException.ThrowIfNullOrWhiteSpace(normalized);
            values.Add(normalized);
        }
        if (!allowUntyped && values.Count == 0) throw new ArgumentException("Missing JWT types.", nameof(types));
    }
    private static string Normalize(string type) => type.StartsWith("application/", StringComparison.OrdinalIgnoreCase) ? type[12..] : type;
    internal bool HasTypes => values.Count > 0;
    internal bool Contains(string? type) => !HasTypes || type != null && values.Contains(Normalize(type));
}

/// <summary>Routes JWT access tokens to their verifier and opaque credentials to introspection. A JWT refusal is final.</summary>
/// <example><code>
/// static Task&lt;Token&lt;IClient, IUser&gt;?&gt; FindAsync(CombinedTokenReader&lt;IClient, IUser&gt; reader, Secret token) =&gt;
///     reader.GetTokenAsync(token.Expose());
/// </code></example>
public sealed class CombinedTokenReader<TClient, TUser> : ITokenReader<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private readonly ITokenReader<TClient, TUser> jwt;
    private readonly ITokenReader<TClient, TUser> introspection;
    private readonly AccessTokenTypes types;
    private readonly AccessTokenTypes? inferred;
    /// <summary>Routes at+jwt by default. A supplied JWKS reader's declared types are also routed to it. For other readers specify all custom JWT types explicitly.</summary>
    public CombinedTokenReader(ITokenReader<TClient, TUser> jwt, ITokenReader<TClient, TUser> introspection, IReadOnlyCollection<string>? jwtTypes = null)
    {
        types = jwtTypes == null ? AccessTokenTypes.Standard : new(jwtTypes);
        if (jwt is JwksTokenReader<TClient, TUser> reader && reader.TokenTypes.HasTypes) inferred = reader.TokenTypes;
        this.jwt = jwt ?? throw new ArgumentNullException(nameof(jwt));
        this.introspection = introspection ?? throw new ArgumentNullException(nameof(introspection));
    }

    /// <inheritdoc/>
    public Task<Token<TClient, TUser>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrEmpty(accessToken) || accessToken == Secret.Placeholder) return Task.FromResult<Token<TClient, TUser>?>(null);
        return (IsTyped(accessToken) ? jwt : introspection).GetTokenAsync(accessToken, cancellationToken);
    }

    private bool IsTyped(string value)
    {
        var parts = value.Split('.', 4);
        if (parts.Length != 3) return false;
        try
        {
            // Routing only. The selected verifier enforces canonical encoding and unique members.
            var header = JsonElement.Parse(System.Buffers.Text.Base64Url.DecodeFromChars(parts[0]));
            return header.ValueKind == JsonValueKind.Object && header.EnumerateObject().Any(x => x.NameEquals("typ") &&
                x.Value.ValueKind == JsonValueKind.String && (types.Contains(x.Value.GetString()) || inferred?.Contains(x.Value.GetString()) == true));
        }
        catch (Exception e) when (e is JsonException or FormatException or InvalidOperationException) { return false; }
    }
}

/// <summary>Limits for introspection responses and optional active-answer caching.</summary>
/// <example><code>
/// static ITokenReader&lt;IClient, IUser&gt; Opaque(Uri endpoint, string clientId, Secret credential,
///     AccessTokenMapping&lt;IClient, IUser&gt; mapping, IntrospectionTokenReaderOptions options) =&gt;
///     new IntrospectionTokenReader&lt;IClient, IUser&gt;(endpoint, clientId, credential, mapping, options: options);
/// </code></example>
public sealed class IntrospectionTokenReaderOptions
{
    /// <summary>Maximum age for cached active answers. Zero disables caching. Revocation can take this long to become visible.</summary>
    public TimeSpan CacheLifetime { get; init; }
    /// <summary>Maximum number of active credentials cached by digest. Budget for up to MaxResponseBytes per entry plus JSON overhead.</summary>
    public int CacheMaxEntries { get; init; } = 10000;
    /// <summary>Maximum bytes read from the issuer per introspection.</summary>
    public int MaxResponseBytes { get; init; } = ProtocolDefaults.MaxResponseBytes;
}

/// <summary>RFC 7662 token reader. By default each lookup checks active state with the authorization server.</summary>
/// <example><code>
/// static ITokenReader&lt;IClient, IUser&gt; Opaque(Uri endpoint, string clientId, Secret credential,
///     AccessTokenMapping&lt;IClient, IUser&gt; mapping, IntrospectionTokenReaderOptions options) =&gt;
///     new IntrospectionTokenReader&lt;IClient, IUser&gt;(endpoint, clientId, credential, mapping, options: options);
/// </code></example>
public sealed class IntrospectionTokenReader<TClient, TUser> : ITokenReader<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private readonly TokenEndpointClient sender;
    private readonly TimeProvider time;
    private readonly IntrospectionTokenReaderOptions limits;
    private readonly Lock cacheLock = new();
    private sealed class Lookups
    {
        internal long Started;
        internal long Inactive;
        internal int Running;
    }
    private readonly Dictionary<string, Lookups> latest = new(StringComparer.Ordinal);
    private readonly OrderedDictionary<string, Entry> entries = new(StringComparer.Ordinal);
    private sealed record Entry(JsonElement Data, DateTimeOffset Started, long Timestamp, DateTimeOffset? ExpiresAt);
    private readonly AccessTokenMapping<TClient, TUser> mapping;

    /// <summary>Configures Basic client authentication. Injected clients must disable redirects and cookies.
    /// Use a dedicated endpoint for this resource or check the audience in the claims mapper.</summary>
    public IntrospectionTokenReader(Uri endpoint, string clientId, Secret clientSecret, AccessTokenMapping<TClient, TUser> mapping, HttpClient? trustedHttpClient = null, TimeProvider? clock = null, TimeSpan? timeout = null, IntrospectionTokenReaderOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        ArgumentNullException.ThrowIfNull(clientSecret);
        ArgumentNullException.ThrowIfNull(mapping);
        ArgumentNullException.ThrowIfNull(mapping.GetClientAsync);
        if (!EndpointHttp.Safe(endpoint, false)) throw new ArgumentException("Unsafe introspection URI.", nameof(endpoint));
        clock ??= TimeProvider.System;
        time = clock;
        limits = options ?? new();
        if (limits.CacheLifetime < TimeSpan.Zero || limits.CacheLifetime > TimeSpan.FromMinutes(5) ||
            limits.CacheMaxEntries < 1 || limits.MaxResponseBytes < 1 || limits.MaxResponseBytes >= Array.MaxLength)
            throw new ArgumentOutOfRangeException(nameof(options));
        sender = new(new(trustedHttpClient ?? EndpointHttp.PublicClient, clock, timeout ?? TimeSpan.FromSeconds(5)), clock, endpoint, clientId, clientSecret, ClientAuthenticationMethod.ClientSecretBasic, null);
        this.mapping = mapping;
    }

    /// <inheritdoc/>
    public async Task<Token<TClient, TUser>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrEmpty(accessToken) || accessToken == Secret.Placeholder) return null;
        Secret credential;
        try { credential = new(accessToken); }
        catch (ArgumentException) { return null; }
        if (limits.CacheLifetime == TimeSpan.Zero)
            return await MapAsync(credential, await FetchAsync(credential, cancellationToken).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
        var bytes = System.Text.Encoding.UTF8.GetBytes(accessToken);
        string digest;
        try { digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(bytes)); }
        finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
        DateTimeOffset start;
        long stamp;
        Entry? hit;
        Lookups? batch = null;
        long ticket = 0;
        lock (cacheLock)
        {
            start = time.GetUtcNow();
            stamp = time.GetTimestamp();
            if (entries.TryGetValue(digest, out hit) &&
                (start < hit.Started || start - hit.Started >= limits.CacheLifetime || time.GetElapsedTime(hit.Timestamp, stamp) >= limits.CacheLifetime ||
                 start >= hit.ExpiresAt))
            {
                entries.Remove(digest);
                hit = null;
            }
            if (hit == null)
            {
                if (!latest.TryGetValue(digest, out batch)) latest[digest] = batch = new();
                batch.Running++;
                ticket = ++batch.Started;
            }
        }
        if (hit != null) return await MapAsync(credential, hit.Data, cancellationToken).ConfigureAwait(false);
        try
        {
            var data = await FetchAsync(credential, cancellationToken).ConfigureAwait(false);
            var token = await MapAsync(credential, data, cancellationToken).ConfigureAwait(false);
            lock (cacheLock)
            {
                // Even an inactive answer from a later lookup supersedes this result.
                if (!data.TryGetProperty("active", out var active) || active.ValueKind != JsonValueKind.True)
                    batch!.Inactive = Math.Max(ticket, batch.Inactive);
                if (batch!.Inactive > ticket) return null;
                if (batch.Started != ticket) return token;
                var now = time.GetUtcNow();
                if (token != null && now >= start && now - start < limits.CacheLifetime &&
                    time.GetElapsedTime(stamp) < limits.CacheLifetime && !(now >= token.AccessTokenExpiresAt))
                {
                    if (entries.Count >= limits.CacheMaxEntries) entries.RemoveAt(0);
                    entries.Add(digest, new(data, start, stamp, token.AccessTokenExpiresAt));
                }
            }
            return token;
        }
        finally
        {
            lock (cacheLock) if (--batch!.Running == 0) latest.Remove(digest);
        }
    }

    private Task<JsonElement> FetchAsync(Secret credential, CancellationToken cancellationToken) =>
        sender.PostAsync(new(StringComparer.Ordinal) { ["token"] = credential.Expose() }, false, cancellationToken, resource: true, maxBytes: limits.MaxResponseBytes);

    private async Task<Token<TClient, TUser>?> MapAsync(Secret credential, JsonElement data, CancellationToken cancellationToken)
    {
        if (!data.TryGetProperty("active", out var active) || active.ValueKind != JsonValueKind.True ||
            !data.TryGetProperty("token_type", out var field) || field.ValueKind != JsonValueKind.String) return null;
        var type = field.GetString()?.ToUpperInvariant();
        return type is "BEARER" or "DPOP" ? await mapping.MapAsync(credential, data, type == "DPOP", cancellationToken, false).ConfigureAwait(false) : null;
    }
}

/// <summary>Issuer trust and validation settings for RFC 9068 access tokens.</summary>
/// <example><code>
/// static ITokenReader&lt;IClient, IUser&gt; Signed(JwksTokenReaderOptions options, AccessTokenMapping&lt;IClient, IUser&gt; mapping) =&gt;
///     new JwksTokenReader&lt;IClient, IUser&gt;(options, mapping);
/// </code></example>
public sealed class JwksTokenReaderOptions
{
    /// <summary>Exact issuer expected in verified claims.</summary>
    public required Uri Issuer { get; init; }
    /// <summary>Audience identifying this protected resource.</summary>
    public required string Audience { get; init; }
    /// <summary>Other exact audiences identifying this API. A token must match at least one accepted audience.</summary>
    public IReadOnlyCollection<string> AdditionalAudiences { get; init; } = [];
    /// <summary>Allowed JOSE access token types. An explicitly empty list disables type checking. Only broaden this check with separate access and ID token audiences.</summary>
    public IReadOnlyCollection<string> Types { get; init; } = ["at+jwt"];
    /// <summary>Name of the required nonempty client identifier claim. Use a dedicated claim distinct from sub, iss and the other identifier.</summary>
    public string ClientIdClaim { get; init; } = "client_id";
    /// <summary>Name of the required nonempty token identifier claim. Use a dedicated claim distinct from sub, iss and the other identifier.</summary>
    public string TokenIdClaim { get; init; } = "jti";
    /// <summary>Explicit issuer key set address. Omit for discovery.</summary>
    public Uri? Jwks { get; init; }
    /// <summary>Allowed signature algorithms. Defaults to ES256, RS256 and platform-supported ML-DSA variants.</summary>
    public IReadOnlyCollection<SigningAlgorithm> Algorithms { get; init; } = System.Security.Cryptography.MLDsa.IsSupported ? Enum.GetValues<SigningAlgorithm>() : [SigningAlgorithm.ES256, SigningAlgorithm.RS256];
    /// <summary>Caller-owned HTTP client. Disable automatic redirects and cookies. Defaults to public addresses only.</summary>
    public HttpClient? TrustedHttpClient { get; init; }
    /// <summary>Time source for JWT validation and key caching.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Leeway for expiry and not-before times.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(ProtocolDefaults.JwksTokenReaderClockSkew);
    /// <summary>Deadline for each discovery or key request.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(ProtocolDefaults.JwksFetchTimeout);
    /// <summary>Age after which a read starts a background refresh.</summary>
    public TimeSpan CacheMaxAge { get; init; } = TimeSpan.FromMinutes(10);
    /// <summary>Hard limit on serving a previously retrieved key set.</summary>
    public TimeSpan MaxStale { get; init; } = TimeSpan.FromHours(24);
    /// <summary>Cooldown between refresh attempts, including failed discovery.</summary>
    public TimeSpan MinFetchInterval { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Maximum bytes per metadata or key set response.</summary>
    public int MaxResponseBytes { get; init; } = ProtocolDefaults.MaxKeySetBytes;
}

/// <summary>Validates typed access tokens against issuer keys. Revocation is not visible until expiry unless separately checked.</summary>
/// <example><code>
/// static ITokenReader&lt;IClient, IUser&gt; Signed(JwksTokenReaderOptions options, AccessTokenMapping&lt;IClient, IUser&gt; mapping) =&gt;
///     new JwksTokenReader&lt;IClient, IUser&gt;(options, mapping);
/// </code></example>
public sealed class JwksTokenReader<TClient, TUser> : ITokenReader<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private readonly JwksTokenReaderOptions options;
    private readonly AccessTokenMapping<TClient, TUser> mapping;
    private readonly HashSet<string> algorithms = new(StringComparer.Ordinal);
    internal AccessTokenTypes TokenTypes => types;
    private readonly ResourceKeys cache;
    private readonly AccessTokenTypes types;
    private readonly HashSet<string> audiences = new(StringComparer.Ordinal);

    /// <summary>Creates a reader with a private issuer cache and asynchronous claims mapping.</summary>
    public JwksTokenReader(JwksTokenReaderOptions options, AccessTokenMapping<TClient, TUser> mapping)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(mapping);
        ArgumentNullException.ThrowIfNull(mapping.GetClientAsync);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentException.ThrowIfNullOrEmpty(options.Audience);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.ClientIdClaim);
        ArgumentException.ThrowIfNullOrWhiteSpace(options.TokenIdClaim);
        types = new(options.Types, allowUntyped: true);
        audiences.Add(options.Audience);
        ArgumentNullException.ThrowIfNull(options.AdditionalAudiences);
        foreach (var audience in options.AdditionalAudiences)
        {
            ArgumentException.ThrowIfNullOrEmpty(audience);
            audiences.Add(audience);
        }
        ArgumentOutOfRangeException.ThrowIfLessThan(options.ClockSkew, TimeSpan.Zero);
        IdTokenValidation.AddAlgorithms(algorithms, options.Algorithms);
        this.options = options;
        this.mapping = mapping;
        cache = new(options);
    }

    /// <inheritdoc/>
    public async Task<Token<TClient, TUser>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrEmpty(accessToken) || accessToken == Secret.Placeholder) return null;
        JsonElement header;
        Secret credential;
        try
        {
            credential = new(accessToken);
            header = IdTokenValidation.Header(credential, algorithms, types);
        }
        catch (Exception error) when (error is UpstreamOAuth2Exception or ArgumentException) { return null; }
        var keys = await cache.GetAsync(false, cancellationToken).ConfigureAwait(false);
        var verified = Verify(keys, header, credential, out var matched);
        if (verified == null && (!matched || !header.TryGetProperty("kid", out _)))
        {
            var refreshed = await cache.GetAsync(true, cancellationToken).ConfigureAwait(false);
            if (!refreshed.Equals(keys)) verified = Verify(refreshed, header, credential, out _);
        }
        return verified is { } claims ? await mapping.MapAsync(credential, claims, false, cancellationToken, clientIdClaim: options.ClientIdClaim).ConfigureAwait(false) : null;
    }

    private JsonElement? Verify(JsonElement keys, JsonElement header, Secret credential, out bool matched)
    {
        matched = false;
        foreach (var candidate in keys.EnumerateArray())
        {
            if (!IdTokenValidation.Candidate(candidate, header)) continue;
            matched = true;
            JsonElement? verified;
            using (var key = IdTokenValidation.TryImport(candidate))
                verified = key?.VerifyAccessToken(credential, options.Issuer.OriginalString, audiences, options.Clock, options.ClockSkew, types, options.ClientIdClaim, options.TokenIdClaim);
            if (verified.HasValue) return verified;
        }
        return null;
    }
}
