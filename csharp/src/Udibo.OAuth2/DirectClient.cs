using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>One relying party and one user session. Never share a session between users. Give each token and refresh store pair a single active DirectClient writer.</summary>
/// <example><code>
/// static DirectClient Configure(DirectClientOptions options) =&gt; new(options);
/// </code></example>
public sealed class DirectClientOptions
{
    /// <summary>Maximum age of pending sign-in state. Defaults to ten minutes. An injected store may expire records earlier.
    /// Timeout.InfiniteTimeSpan disables this age check. Keep a short finite deadline for browser sign-in.</summary>
    public TimeSpan AuthRequestLifetime { get; init; } = AuthRequestRecord.Lifetime;
    internal string DefaultReturnTo { get; init; } = "/";
    internal Presence<long> LegacyMaxAge { get; init; }
    internal int MaxReturnToLength { get; init; } = RedirectUris.DefaultMaxReturnToLength;
    internal DirectClient? KeyOwner { get; init; }
    /// <summary>Optional pinned public JWKS document. Disables remote key retrieval even on a key miss.</summary>
    public JsonElement? IdTokenKeys { get; init; }
    /// <summary>Default authorization fields. Per-login extras override these values.</summary>
    public IReadOnlyDictionary<string, string>? AuthorizationParameters { get; init; }
    /// <summary>Trusted ID and logout token algorithms. Discovery may further restrict these.</summary>
    public IReadOnlyCollection<SigningAlgorithm> IdTokenAlgorithms { get; init; } = [SigningAlgorithm.ES256, SigningAlgorithm.RS256];
    /// <summary>Issuer used for discovery and exact ID token verification.</summary>
    public required Uri Issuer { get; init; }
    /// <summary>Optional trusted browser origin for the authorization and callback URLs. Also accepts
    /// the issuer at this origin with its original path. Discovery, keys and token endpoints stay pinned.
    /// Use a separate client and session per deployment. Never copy a request Host header here.</summary>
    public Uri? AuthorizationOrigin { get; init; }
    /// <summary>Explicit addresses disable discovery. The expected issuer remains required.</summary>
    public AuthorizationServerEndpoints? Endpoints { get; init; }
    /// <summary>Registered OAuth client identifier.</summary>
    public required string ClientId { get; init; }
    /// <summary>Confidential client secret. Omit for a public client.</summary>
    public Secret? ClientSecret { get; init; }
    /// <summary>Defaults to Basic for confidential clients and none for public clients.</summary>
    public ClientAuthenticationMethod? AuthenticationMethod { get; init; }
    /// <summary>Registered callback address sent with authorization and token requests.</summary>
    public Uri? RedirectUri { get; init; }
    /// <summary>Scope to request when login supplies no override.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Caller-owned proof key. Retain it for the lifetime of bound tokens.</summary>
    public DpopKey? ProofKey { get; init; }
    /// <summary>A random, private session binding of at least 32 bytes. Supply the same secret to resume a sign-in across instances.
    /// Defaults to a fresh binding per instance. Isolate store capacity per client.</summary>
    public Secret? SessionBinding { get; init; }
    /// <summary>Pending sign-ins. Defaults to a private bounded in-memory store.</summary>
    public IAuthRequestStorage? AuthRequestStorage { get; init; }
    /// <summary>Access and verified identity token storage. Defaults to session-local memory.</summary>
    public ITokenStorage? TokenStorage { get; init; }
    /// <summary>Refresh credentials. Defaults to session-local memory.</summary>
    public IRefreshTokenStorage? RefreshTokenStorage { get; init; }
    /// <summary>Cache shared only by clients using the same network trust policy.</summary>
    public IDiscoveryCache? DiscoveryCache { get; init; }
    /// <summary>Caller-owned transport. Disable automatic redirects and cookies. The default permits public addresses only.</summary>
    public HttpClient? TrustedHttpClient { get; init; }
    /// <summary>Clock for claims and session deadlines.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Optional caller-owned source for sign-in state and PKCE verifiers.
    /// Defaults to the platform cryptographic generator. Supply only a thread-safe,
    /// cryptographically secure generator in production. Deterministic implementations
    /// are for isolated tests only. The caller disposes it after all sign-ins finish.</summary>
    public RandomNumberGenerator? LoginRandom { get; init; }
    /// <summary>Deadline per HTTP exchange. Defaults to ten seconds.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(ProtocolDefaults.RequestTimeout);
    /// <summary>Allow HTTP beyond local development hosts. Use only for controlled tests.</summary>
    public bool AllowInsecureEndpoints { get; init; }
}

/// <summary>Parameters specific to one sign-in.</summary>
/// <example><code>
/// static Task&lt;AuthorizationRedirect&gt; SignInAsync(DirectClient client) =&gt;
///     client.LoginAsync(new LoginOptions { ReturnTo = "/notes" });
/// </code></example>
public sealed class LoginOptions
{
    internal bool? ScopeForwarded { get; init; }
    internal Secret? ReplacesSession { get; init; }
    /// <summary>Replaces the configured scope for this request.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Application path retained locally until the callback.</summary>
    public string? ReturnTo { get; init; }
    /// <summary>Additional authorization fields. Protocol-owned names are reserved regardless of case.</summary>
    public IReadOnlyDictionary<string, string>? ExtraParameters { get; init; }
}

/// <summary>Location and correlation value for an authorization redirect. Keep both out of logs.</summary>
/// <example><code>
/// static Task&lt;AuthorizationRedirect&gt; SignInAsync(DirectClient client) =&gt;
///     client.LoginAsync(new LoginOptions { ReturnTo = "/notes" });
/// </code></example>
public sealed class AuthorizationRedirect
{
    internal AuthorizationRedirect(Uri url, string state) { Url = url; State = state; }
    /// <summary>Navigate the user agent to this authorization URL.</summary>
    public Uri Url { get; }
    /// <summary>Unpredictable correlation value. Bind it to the current browser session.</summary>
    public string State { get; }
}

/// <summary>A session-scoped OAuth client with issuer validation and S256 proof keys.</summary>
/// <example>Use Udibo.OAuth2.Testing for the in-memory fixture.
/// <code run="true">
/// using var tenant = new FakeTenant();
/// using var http = tenant.CreateHttpClient();
/// var callback = new Uri("https://app.example/callback");
/// var app = tenant.AddClient(callback, confidential: false);
/// tenant.SignInAs(tenant.AddUser(["posts:read"]));
/// var client = new DirectClient(new()
/// {
///     Issuer = tenant.Issuer, ClientId = app.Id, RedirectUri = callback,
///     Scope = Scope.Parse("openid"), TrustedHttpClient = http
/// });
/// var login = await client.LoginAsync();
/// using var browser = await http.GetAsync(login.Url);
/// var result = await client.HandleAuthorizationCallbackAsync(browser.Headers.Location!);
/// if (result.Tokens.IdToken is null) throw new InvalidOperationException();
/// </code>
/// </example>
public sealed partial class DirectClient
{
    private static readonly HashSet<string> Owned = new(StringComparer.OrdinalIgnoreCase)
        {"response_type","client_id","redirect_uri","state","code_challenge","code_challenge_method","scope","nonce","request","request_uri"};
    internal static bool AcceptsParameter(string name) =>
        !string.IsNullOrEmpty(name) && name.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') && !Owned.Contains(name);

    private readonly Secret binding;
    private readonly Uri? callbackUri;
    private readonly string? alternateIssuer;

    private static string Retarget(Uri endpoint, string origin, bool issuer = false)
    {
        var text = endpoint.OriginalString;
        int path = text.IndexOfAny(['/', '?'], endpoint.Scheme.Length + 3);
        var suffix = path < 0 ? "" : text[path..];
        return origin + (issuer || suffix.StartsWith('/') ? suffix : "/" + suffix);
    }

    internal string RequestKey(string state)
    {
        var key = Encoding.UTF8.GetBytes(binding.Expose());
        try
        {
            var fields = string.Join('\0', options.Issuer.OriginalString, options.ClientId, options.RedirectUri?.OriginalString,
                options.Endpoints?.Token?.OriginalString, options.Endpoints?.Authorization?.OriginalString, state);
            var bytes = Encoding.UTF8.GetBytes(alternateIssuer == null ? fields : "origin\0" + alternateIssuer + "\0" + fields);
            return Base64Url.EncodeToString(HMACSHA256.HashData(key, bytes));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    private readonly DirectClientOptions options;
    private readonly HashSet<string> identityAlgorithms = new(StringComparer.Ordinal);
    private readonly IssuerDiscovery discovery;
    private readonly IAuthRequestStorage pending;
    private readonly ClientAuthenticationMethod authentication;
    private readonly JsonElement? pinnedKeys;
    private readonly Dictionary<string, string> authorizationDefaults = new(StringComparer.Ordinal);
    private readonly EndpointHttp transport;
    private readonly ITokenStorage tokens;
    private readonly IRefreshTokenStorage refresh;

    /// <summary>Validates configuration without contacting the issuer. The caller owns injected transports and keys.</summary>
    public DirectClient(DirectClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Clock);
        AuthRequestRecord.ValidateLifetime(options.AuthRequestLifetime);
        IdTokenValidation.AddAlgorithms(identityAlgorithms, options.IdTokenAlgorithms);
        ArgumentException.ThrowIfNullOrEmpty(options.ClientId);
        if (options.ClientId.Any(char.IsControl)) throw new ArgumentException("Invalid client identifier.", nameof(options));
        binding = options.SessionBinding ?? Pkce.GenerateVerifier();
        if (Encoding.UTF8.GetByteCount(binding.Expose()) < 32) throw new ArgumentException("Session binding is too short.", nameof(options));
        if (options.IdTokenKeys is { } jwks)
        {
            if (options.Endpoints?.Jwks != null || jwks.ValueKind != JsonValueKind.Object ||
                jwks.EnumerateObject().Count(p => p.NameEquals("keys")) != 1 ||
                !jwks.TryGetProperty("keys", out var set) || set.ValueKind != JsonValueKind.Array || set.GetArrayLength() == 0 ||
                set.EnumerateArray().Any(k => k.ValueKind != JsonValueKind.Object ||
                    k.EnumerateObject().Any(p => p.Name is "d" or "k" or "priv" or "p" or "q" or "dp" or "dq" or "qi" or "oth") ||
                    !k.TryGetProperty("kty", out var type) || type.ValueKind != JsonValueKind.String))
                throw new ArgumentException("Supply one public JWKS document or one JWKS address.", nameof(options));
            pinnedKeys = set.Clone();
        }
        if (options.AuthorizationParameters != null)
            foreach (var (name, value) in options.AuthorizationParameters)
            {
                if (!AcceptsParameter(name) || value == null || name == "max_age" && ProtocolText.ParseNonNegativeInteger(value) == null)
                    throw new ArgumentException("Invalid fixed authorization parameter.", nameof(options));
                authorizationDefaults.Add(name, value);
            }
        if (pinnedKeys == null && options.Endpoints is { Jwks: null } configured && (configured.Authorization != null || configured.DeviceAuthorization != null))
            throw new ArgumentException("Authorization and device endpoints require a JWKS endpoint.", nameof(options));
        if (options.RedirectUri is { } callback && (!callback.IsAbsoluteUri || callback.Fragment.Length != 0 ||
            callback.UserInfo.Length != 0 || callback.OriginalString.Any(c => char.IsControl(c) || c == '\\') ||
            (callback.Scheme is "http" or "https" ? !EndpointHttp.Safe(callback, options.AllowInsecureEndpoints) : !callback.Scheme.Contains('.', StringComparison.Ordinal)) ||
            callback.Query.Length > 1 && ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(callback.Query[1..])).Any(x => x.Key is "code" or "state" or "iss" or "error" or "error_description" or "error_uri")))
            throw new ArgumentException("Expected a registered absolute callback without a fragment.", nameof(options));
        authentication = options.AuthenticationMethod ?? (options.ClientSecret is null ? ClientAuthenticationMethod.None : ClientAuthenticationMethod.ClientSecretBasic);
        if (!authentication.IsKnown || (authentication == ClientAuthenticationMethod.None) != (options.ClientSecret is null) || options.ClientSecret?.Expose().Length == 0)
            throw new ArgumentException("Client authentication method and credentials disagree.", nameof(options));
        options.Endpoints?.Validate(options.AllowInsecureEndpoints);
        discovery = new(options.Issuer, options.TrustedHttpClient, options.DiscoveryCache, options.Clock, options.Timeout, options.AllowInsecureEndpoints);
        callbackUri = options.RedirectUri;
        if (options.AuthorizationOrigin is { } origin)
        {
            if (!EndpointHttp.Safe(origin, options.AllowInsecureEndpoints) || origin.Query.Length != 0 ||
                origin.AbsolutePath != "/" || origin.OriginalString != origin.GetLeftPart(UriPartial.Authority) && origin.OriginalString != origin.GetLeftPart(UriPartial.Authority) + "/" ||
                callbackUri is { Scheme: not ("http" or "https") })
                throw new ArgumentException("Expected a trusted canonical HTTP origin and a web callback.", nameof(options));
            var authority = origin.GetLeftPart(UriPartial.Authority);
            alternateIssuer = Retarget(options.Issuer, authority, issuer: true);
            if (callbackUri != null) callbackUri = new(Retarget(callbackUri, authority));
        }
        transport = new(options.TrustedHttpClient ?? EndpointHttp.PublicClient, options.Clock, options.Timeout);
        pending = options.AuthRequestStorage ?? new MemoryAuthRequestStorage(options.Clock, lifetime: options.AuthRequestLifetime);
        tokens = options.TokenStorage ?? new MemoryTokenStorage();
        refresh = options.RefreshTokenStorage ?? new MemoryRefreshTokenStorage();
        this.options = options;
    }

    private sealed record Snapshot(AuthorizationServerEndpoints Endpoints, JsonElement Document, DateTimeOffset? ExpiresAt);
    private readonly Lock discoveryGate = new();
    private TaskCompletionSource<Snapshot>? discoveryLoad;
    private volatile Snapshot? lastDiscovery;

    /// <summary>Public identifier sent with authorization requests.</summary>
    public string ClientId => options.ClientId;
    /// <summary>Effective callback address after applying the configured public origin.</summary>
    public Uri? RedirectUri => callbackUri;
    /// <summary>Whether the client is configured to send proof-of-possession requests.</summary>
    public bool UsesDpop => options.ProofKey != null;
    /// <summary>Last successfully validated issuer document, possibly expired. Reading never starts I/O.</summary>
    public JsonElement? Metadata => lastDiscovery?.Document;
    /// <summary>Configured or last discovered authorization endpoint before applying AuthorizationOrigin. Reading never starts I/O.</summary>
    public Uri? AuthorizationEndpoint => (options.Endpoints ?? lastDiscovery?.Endpoints)?.Authorization;
    /// <summary>Configured or last discovered logout endpoint. Reading never starts I/O.</summary>
    public Uri? EndSessionEndpoint => (options.Endpoints ?? lastDiscovery?.Endpoints)?.EndSession;

    /// <summary>Resolve and validate the issuer document using the configured cache. Unavailable when explicit endpoints disable discovery.</summary>
    public async Task<JsonElement> DiscoverAsync(CancellationToken cancellationToken = default) =>
        (await DiscoverSnapshotAsync(cancellationToken).ConfigureAwait(false)).Document;

    private Task<Snapshot> DiscoverSnapshotAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (options.Endpoints != null) throw new InvalidOperationException("Explicit endpoints disable discovery.");
        var now = options.Clock.GetUtcNow().ToUnixTimeMilliseconds();
        TaskCompletionSource<Snapshot> load;
        lock (discoveryGate)
        {
            if (lastDiscovery is { } snapshot && (snapshot.ExpiresAt == null || snapshot.ExpiresAt.Value.ToUnixTimeMilliseconds() > now))
                return Task.FromResult(snapshot);
            if (discoveryLoad != null) return discoveryLoad.Task.WaitAsync(cancellationToken);
            discoveryLoad = load = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }
        _ = LoadDiscoveryAsync(load);
        return load.Task.WaitAsync(cancellationToken);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Deliver the original failure to every waiter.")]
    private async Task LoadDiscoveryAsync(TaskCompletionSource<Snapshot> load)
    {
        try
        {
            var entry = await discovery.DiscoverAsync(CancellationToken.None).ConfigureAwait(false);
            var snapshot = new Snapshot(AuthorizationServerEndpoints.Read(entry.Metadata, options.AllowInsecureEndpoints), entry.Metadata, entry.ExpiresAt);
            lock (discoveryGate)
            {
                lastDiscovery = snapshot;
                discoveryLoad = null;
                load.SetResult(snapshot);
            }
        }
        catch (Exception error)
        {
            lock (discoveryGate)
            {
                discoveryLoad = null;
                if (error is OperationCanceledException cancelled) load.SetCanceled(cancelled.CancellationToken);
                else
                {
                    load.SetException(error);
                    _ = load.Task.Exception;
                }
            }
        }
    }

    /// <summary>Read claims from a token already verified by this client. This method performs no authentication.
    /// For tokens from other sources call VerifyIdTokenAsync instead.</summary>
    public static JsonElement DecodeUnverifiedIdToken(Secret idToken)
    {
        ArgumentNullException.ThrowIfNull(idToken);
        var parts = idToken.Expose().Split('.', 4);
        if (parts.Length != 3 || !CryptoProvider.TryDecode(parts[1], out var bytes)) throw new FormatException("Invalid ID token payload.");
        try
        {
            var claims = JsonElement.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
            if (claims.ValueKind != JsonValueKind.Object) throw new FormatException("Invalid ID token payload.");
            return claims;
        }
        catch (JsonException e) { throw new FormatException("Invalid ID token payload.", e); }
    }

    private async Task<(AuthorizationServerEndpoints Endpoints, JsonElement? Metadata)> ResolveAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (options.Endpoints is { } endpoints) return (endpoints, null);
        var snapshot = await DiscoverSnapshotAsync(cancellationToken).ConfigureAwait(false);
        return (snapshot.Endpoints, snapshot.Document);
    }

    /// <summary>Builds an authorization code redirect and stores a single-use PKCE verifier.</summary>
    public async Task<AuthorizationRedirect> LoginAsync(LoginOptions? login = null, CancellationToken cancellationToken = default)
    {
        var extra = new Dictionary<string, string>(authorizationDefaults, StringComparer.Ordinal);
        if (login?.ExtraParameters is { } supplied)
            foreach (var (name, value) in supplied)
            {
                if (!AcceptsParameter(name))
                    throw new ArgumentException("Invalid or reserved authorization parameter.", nameof(login));
                ArgumentNullException.ThrowIfNull(value);
                extra[name] = value;
            }
        var (endpoints, _) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var endpoint = endpoints.Authorization ?? throw EndpointHttp.Invalid("Missing authorization endpoint.");
        if (options.AuthorizationOrigin is { } origin) endpoint = new(Retarget(endpoint, origin.GetLeftPart(UriPartial.Authority)));
        var state = Secret.RandomToken(32, options.LoginRandom).Expose();
        var verifier = Secret.RandomToken(32, options.LoginRandom);
        var scope = login?.Scope ?? options.Scope;
        var fields = new List<KeyValuePair<string, string>>();
        if (endpoint.Query.Length > 1)
            foreach (var pair in ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(endpoint.Query[1..])))
                if (!Owned.Contains(pair.Key) && !extra.ContainsKey(pair.Key)) fields.Add(pair);
        fields.Add(new("response_type", "code"));
        fields.Add(new("client_id", options.ClientId));
        fields.Add(new("state", state));
        fields.Add(new("code_challenge", Pkce.Challenge(verifier)));
        fields.Add(new("code_challenge_method", "S256"));
        if (callbackUri is { } redirect) fields.Add(new("redirect_uri", redirect.OriginalString));
        if (scope is { Tokens.Count: > 0 }) fields.Add(new("scope", scope.ToString()));
        fields.AddRange(extra);
        var ages = fields.Where(x => x.Key == "max_age").Select(x => x.Value).ToArray();
        var maxAge = Presence<long>.Null;
        if (ages.Length > 0)
        {
            if (ages.Length != 1 || ProtocolText.ParseNonNegativeInteger(ages[0]) is not { } seconds || scope?.Tokens.Contains("openid") != true)
                throw new ArgumentException("max_age requires openid scope and one nonnegative safe integer.", nameof(login));
            maxAge = Presence<long>.FromValue(seconds);
        }
        using var form = new FormUrlEncodedContent(fields);
        var query = await form.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        var url = new UriBuilder(endpoint) { Query = query }.Uri;
        await pending.SetAsync(RequestKey(state), new(verifier, options.Clock.GetUtcNow()) { MaxAge = maxAge, ScopeForwarded = login?.ScopeForwarded, Scope = scope, ReturnTo = login?.ReturnTo, ReplacesSession = login?.ReplacesSession }, cancellationToken).ConfigureAwait(false);
        return new(url, state);
    }
}
