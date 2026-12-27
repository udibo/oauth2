using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace Udibo.OAuth2;

/// <summary>Browser-facing session snapshot. Contains only the user profile, expiration delay and logout path.</summary>
/// <example><code>
/// static bool SignedIn(BffSessionState value) =&gt; value.IsAuthenticated;
/// </code></example>
public sealed class BffSessionState
{
    internal BffSessionState(SessionData? data, string logoutPath, TimeProvider clock)
    {
        if (data == null) return;
        IsAuthenticated = true;
        profile = data.ProfileForTransport();
        LogoutPath = logoutPath;
        if (data.Tokens.AccessTokenExpiresAt is { } end)
            SessionExpiresIn = Math.Max(0, (long)Math.Round((end - clock.GetUtcNow()).TotalSeconds, MidpointRounding.AwayFromZero));
    }
    private readonly JsonObject? profile;
    /// <summary>Whether an active session exists.</summary>
    [JsonPropertyName("isAuthenticated")]
    public bool IsAuthenticated { get; }
    /// <summary>A detached copy of the application-supplied user profile when available.</summary>
    [JsonPropertyName("user")]
    public JsonObject? User => profile?.DeepClone().AsObject();
    /// <summary>Seconds until the current access token expires, or null if unknown.</summary>
    [JsonPropertyName("sessionExpiresIn")]
    public long? SessionExpiresIn { get; }
    /// <summary>The local logout path for an authenticated browser.</summary>
    [JsonPropertyName("logoutUrl")]
    public string? LogoutPath { get; }
}

[JsonSerializable(typeof(BffSessionState))]
internal sealed partial class BffJsonContext : JsonSerializerContext;

/// <summary>Distinct absolute paths on the trusted application origin.</summary>
/// <example><code>
/// static BffPaths Endpoints(BffOptions options) =&gt; options.Paths;
/// </code></example>
public sealed record BffPaths
{
    /// <summary>Start a login.</summary>
    public string Login { get; init; } = "/auth/login";
    /// <summary>Registered OAuth redirect.</summary>
    public string Callback { get; init; } = "/auth/callback";
    /// <summary>Read browser session details.</summary>
    public string Session { get; init; } = "/auth/session";
    /// <summary>End the browser session.</summary>
    public string Logout { get; init; } = "/auth/logout";
    /// <summary>Receive a provider logout.</summary>
    public string Backchannel { get; init; } = "/auth/backchannel";

    internal void Validate(string? prefix, bool backchannel)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var path in backchannel ? new[] { Login, Callback, Session, Logout, Backchannel } : new[] { Login, Callback, Session, Logout })
        {
            if (string.IsNullOrEmpty(path) || !path.StartsWith('/') || path.EndsWith('/') || path.Contains("//", StringComparison.Ordinal) ||
                path.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('/' or '_' or '-')) || !seen.Add(path) ||
                prefix != null && (path.Equals(prefix, StringComparison.OrdinalIgnoreCase) || path.StartsWith(prefix + "/", StringComparison.OrdinalIgnoreCase)))
                throw new ArgumentException("Invalid or overlapping BFF routes.");
        }
    }
}

/// <summary>Sanitized sign-in failure. The description is local and contains no upstream text or callback parameters.</summary>
/// <param name="Code">The validated error code.</param>
/// <param name="Description">A fixed explanation suitable for the browser.</param>
/// <example><code>
/// static bool HasCause(BffCallbackError failure) =&gt; failure.Cause is not null;
/// </code></example>
public sealed record BffCallbackError(ErrorCode Code, string Description)
{
    /// <summary>Optional server-side diagnostic information. Never forward this to a browser or log it without redaction.</summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public Exception? Cause { get; internal init; }
    /// <inheritdoc/>
    public override string ToString() => Code.ToString();
}

/// <summary>The browser cannot reliably store a session cookie of this size.</summary>
/// <example><code>
/// static bool TooLarge(SessionCookieTooLargeException value) =&gt; value.Size &gt; value.Limit;
/// </code></example>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032", Justification = "A size and limit are required to diagnose the configured session store.")]
public sealed class SessionCookieTooLargeException : Exception
{
    /// <summary>Report the encoded name and value length in bytes, without retaining the cookie.</summary>
    public SessionCookieTooLargeException(int size, int limit) : base(FormattableString.Invariant($"The {size}-byte session cookie exceeds the {limit}-byte limit. Use a stateful session store."))
    {
        Size = size;
        Limit = limit;
    }
    /// <summary>Encoded name, equals sign and value length in bytes.</summary>
    public int Size { get; }
    /// <summary>Maximum permitted length in bytes.</summary>
    public int Limit { get; }
}

/// <summary>Ownership of the session behind the browser cookie.</summary>
/// <example><code>
/// static bool ApplicationOwnsLifetime(BffSessionMode value) =&gt; value == BffSessionMode.Shared;
/// </code></example>
public enum BffSessionMode
{
    /// <summary>The backend creates a fresh session on each successful sign-in.</summary>
    Own,
    /// <summary>The application controls the session lifetime and renews its identifier at login.</summary>
    Shared
}

/// <summary>Trusted server configuration for one browser application and issuer.</summary>
/// <example><code>
/// static BffPaths Endpoints(BffOptions options) =&gt; options.Paths;
/// </code></example>
public sealed record BffOptions
{
    /// <summary>Optionally render a sign-in error page or redirect to a trusted local path.
    /// Return a new response. The caller of HandleAsync disposes it. The BFF adds pending cookies and no-store headers.</summary>
    public Func<HttpRequestMessage, BffCallbackError, CancellationToken, Task<HttpResponseMessage>>? OnCallbackErrorAsync { get; init; }
    /// <summary>Local endpoints, distinct from the proxy mount.</summary>
    public BffPaths Paths { get; init; } = new();
    /// <summary>Public application origin. Never derive it from a request header.</summary>
    public required Uri Origin { get; init; }
    /// <summary>Trusted issuer identifier.</summary>
    public required Uri Issuer { get; init; }
    /// <summary>Registered client identifier.</summary>
    public required string ClientId { get; init; }
    /// <summary>Optional confidential client secret.</summary>
    public Secret? ClientSecret { get; init; }
    /// <summary>Token endpoint authentication. Defaults to Basic with a secret and none without one.</summary>
    public ClientAuthenticationMethod? AuthenticationMethod { get; init; }
    /// <summary>Trusted ID and logout token algorithms, further restricted by discovery.</summary>
    public IReadOnlyCollection<SigningAlgorithm> IdTokenAlgorithms { get; init; } = [SigningAlgorithm.ES256, SigningAlgorithm.RS256];
    /// <summary>Optional pinned public JWKS for ID and logout tokens.</summary>
    public JsonElement? IdTokenKeys { get; init; }
    /// <summary>Scopes requested at login.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Defaults to Own. With Shared, use the application's cookie name and store. The application
    /// must issue a fresh identifier on successful login or rotate it when attaching the tokens.
    /// A cross-site callback may omit a Strict cookie, in which case a new session is created.</summary>
    public BffSessionMode SessionMode { get; init; }
    /// <summary>Lifetime to set when a shared store returns a new cookie. Omit for a browser session cookie.</summary>
    public TimeSpan? SharedCookieMaxAge { get; init; }
    /// <summary>Session storage dedicated to this application and issuer.</summary>
    public required ISessionStore Sessions { get; init; }
    /// <summary>Refresh lead time for in-process protection without a proxy.</summary>
    public TimeSpan RefreshSkew { get; init; } = TimeSpan.FromSeconds(30);
    /// <summary>Allow overlapping requests to follow a rotated cookie for this long without a proxy.</summary>
    public TimeSpan RotatedCookieGrace { get; init; } = TimeSpan.FromSeconds(10);
    /// <summary>Limit retained cookie successors without a proxy.</summary>
    public int MaxRotatedCookies { get; init; } = 1000;
    /// <summary>Optional authenticated proxy for a trusted API.</summary>
    public BffProxyOptions? Proxy { get; init; }
    /// <summary>Deadline for pending sign-in records. An injected store may expire them sooner.</summary>
    public TimeSpan AuthRequestLifetime { get; init; } = AuthRequestRecord.Lifetime;
    /// <summary>Independent lifetime of the browser cookie that binds a sign-in to this browser.</summary>
    public TimeSpan LoginStateLifetime { get; init; } = AuthRequestRecord.Lifetime;
    /// <summary>Shared pending sign-in storage. Supply either Pending or CookiePending.</summary>
    public IAuthRequestStorage? Pending { get; init; }
    /// <summary>Stateless alternative to Pending. Caller owns the key lifetime.</summary>
    public EncryptedCookieAuthRequestStorage? CookiePending { get; init; }
    /// <summary>Application-specific random binding of at least 32 bytes. Configure the same value on all replicas.</summary>
    public Secret? SessionBinding { get; init; }
    /// <summary>Session cookie policy. The login-state cookie always permits safe cross-site navigation.</summary>
    public BffCookieOptions Cookie { get; init; } = new();
    /// <summary>Redirect through the provider end-session endpoint after local logout.</summary>
    public bool RpInitiatedLogout { get; init; }
    /// <summary>Enable verified back-channel logout with replay protection.</summary>
    public BffBackchannelOptions? BackchannelLogout { get; init; }
    /// <summary>Absolute session lifetime, at most 400 days.</summary>
    public TimeSpan SessionMaxAge { get; init; } = TimeSpan.FromDays(14);
    /// <summary>Safe local destination after sign-in.</summary>
    public string DefaultReturnTo { get; init; } = "/";
    /// <summary>Maximum return path length in UTF-16 code units. Use int.MaxValue for no additional limit.</summary>
    public int MaxReturnToLength { get; init; } = RedirectUris.DefaultMaxReturnToLength;
    /// <summary>Enforce request provenance and the browser CSRF header.</summary>
    public bool CsrfEnabled { get; init; } = true;
    /// <summary>Required non-simple request header for browser API calls.</summary>
    public string CsrfHeader { get; init; } = "x-csrf";
    /// <summary>When set, require this exact header value.</summary>
    public string? CsrfValue { get; init; }
    /// <summary>Trusted authorization parameters supplied on each login, including max_age.</summary>
    public IReadOnlyDictionary<string, string>? AuthorizationParameters { get; init; }
    /// <summary>Query field names the browser may send to the issuer. Only these exact names are forwarded.
    /// Pin authentication controls such as max_age and acr_values in AuthorizationParameters instead.</summary>
    public IReadOnlyCollection<string> ForwardedAuthorizationParameters { get; init; } = [];
    /// <summary>Optional transformation of verified claims into browser-visible account data.</summary>
    public Func<TokenBundle, JsonObject?, CancellationToken, Task<JsonObject?>>? ResolveUserAsync { get; init; }
    /// <summary>Shared issuer metadata cache.</summary>
    public IDiscoveryCache? DiscoveryCache { get; init; }
    /// <summary>Dedicated transport with cookies and redirects disabled. Restrict its destinations to trusted endpoints.</summary>
    public HttpClient? TrustedHttpClient { get; init; }
    /// <summary>Permit HTTP for local development.</summary>
    public bool AllowInsecureEndpoints { get; init; }
    /// <summary>Session and token clock.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Optional caller-owned source for sign-in state and PKCE verifiers.
    /// Defaults to the platform cryptographic generator. Supply only a thread-safe,
    /// cryptographically secure generator in production. Deterministic implementations
    /// are for isolated tests only. The caller disposes it after all sign-ins finish.</summary>
    public RandomNumberGenerator? LoginRandom { get; init; }
}

/// <summary>Backend for a browser application. Keep a single instance across requests and keep all credentials on the server.</summary>
/// <example>
/// <code run="true">
/// var backend = new Bff(new()
/// {
///     Origin = new("https://app.example"), Issuer = new("https://login.example"),
///     ClientId = "blog", Scope = Scope.Parse("openid profile"),
///     Sessions = new MemorySessionStore(), Pending = new MemoryAuthRequestStorage(shared: true)
/// });
/// var next = backend.LoginContinuation("/posts");
/// if (!next.StartsWith("/auth/login", StringComparison.Ordinal)) throw new InvalidOperationException();
/// </code>
/// </example>
public sealed partial class Bff
{
    private readonly BffOptions options;
    private readonly IAuthRequestStorage pending;
    private readonly Presence<long> pinnedMaxAge;
    private readonly Secret binding;
    private readonly IDiscoveryCache discovery;
    private bool Shared => options.SessionMode == BffSessionMode.Shared;
    internal BffCookieOptions LoginCookie { get; }
    private readonly DirectClient keyOwner;
    private readonly Uri callback;
    private Uri? authorizationEndpoint;
    private readonly string cookieName;
    private readonly string loginName;
    /// <summary>Effective session cookie name including any security prefix.</summary>
    public string CookieName => cookieName;
    /// <summary>Effective cookie name for the pending sign-in state.</summary>
    public string LoginStateCookieName => loginName;
    /// <summary>Header required for cookie-authenticated requests, or null when disabled.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Globalization", "CA1308", Justification = "HTTP header names use lowercase ASCII in the shared BFF interface.")]
    public string? CsrfHeaderName => options.CsrfEnabled ? options.CsrfHeader.ToLowerInvariant() : null;
    /// <summary>Application-owned session store for test setup. Use the BFF methods for production requests.</summary>
    public ISessionStore SessionStore => options.Sessions;
    /// <summary>Time source used to evaluate session lifetimes.</summary>
    public TimeProvider Clock => options.Clock;

    /// <summary>Configured sign-in, session and logout paths.</summary>
    public BffPaths Paths => options.Paths;
    /// <summary>Configured API mount or null if the proxy is disabled.</summary>
    public string? ProxyPrefix => options.Proxy?.Prefix;
    /// <summary>True when the receiver for provider logout is enabled.</summary>
    public bool BackchannelEnabled => options.BackchannelLogout != null;

    /// <summary>Validate trusted configuration before handling requests.</summary>
    public Bff(BffOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.Paths);
        options.Paths.Validate(options.Proxy?.Prefix, options.BackchannelLogout != null);
        ArgumentNullException.ThrowIfNull(options.Origin);
        ArgumentNullException.ThrowIfNull(options.Sessions);
        ArgumentNullException.ThrowIfNull(options.Cookie);
        if (!EndpointHttp.Safe(options.Origin, options.AllowInsecureEndpoints) || options.Origin.PathAndQuery != "/") throw new ArgumentException("Expected an application origin.", nameof(options));
        if ((options.Pending == null) == (options.CookiePending == null)) throw new ArgumentException("Choose one pending request store.", nameof(options));
        if (!Enum.IsDefined(options.SessionMode) || options.SharedCookieMaxAge is { } sharedAge &&
            (options.SessionMode != BffSessionMode.Shared || sharedAge < TimeSpan.FromSeconds(1) || sharedAge > TimeSpan.FromDays(400)))
            throw new ArgumentException("Invalid session mode or cookie lifetime.", nameof(options));
        if (options.SessionMaxAge < TimeSpan.FromSeconds(1) || options.SessionMaxAge > TimeSpan.FromDays(400) ||
            options.SessionMode == BffSessionMode.Own && options.Sessions is IBoundedSessionStore bounded && Math.Ceiling(bounded.MaxAge.TotalSeconds) > Math.Ceiling(options.SessionMaxAge.TotalSeconds)) throw new ArgumentException("Incompatible session lifetime.", nameof(options));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(options.MaxReturnToLength);
        if (options.DefaultReturnTo == null || RedirectUris.SafeReturnTo(options.DefaultReturnTo, maxLength: int.MaxValue) != options.DefaultReturnTo) throw new ArgumentException("Expected a local return path.", nameof(options));
        if (options.CsrfHeader is not { Length: > 2 } header || !header.StartsWith("X-", StringComparison.OrdinalIgnoreCase) ||
            !header.All(c => char.IsAsciiLetterOrDigit(c) || c == '-') || header.StartsWith("X-Forwarded-", StringComparison.OrdinalIgnoreCase) ||
            header.Equals("X-Real-IP", StringComparison.OrdinalIgnoreCase) || options.CsrfValue is { } expected && string.IsNullOrWhiteSpace(expected))
            throw new ArgumentException("Expected a custom CSRF header.", nameof(options));
        if (options.BackchannelLogout is { } receiver && (options.Sessions is not IBackchannelLogoutStore || receiver.MaxBodyBytes <= 0 || receiver.ReplayStore == null))
            throw new ArgumentException("Back-channel logout requires a searchable store, a replay store and a positive body limit.", nameof(options));
        ArgumentNullException.ThrowIfNull(options.ForwardedAuthorizationParameters);
        ArgumentNullException.ThrowIfNull(options.IdTokenAlgorithms);
        this.options = options with
        {
            IdTokenAlgorithms = options.IdTokenAlgorithms.ToArray(),
            IdTokenKeys = options.IdTokenKeys?.Clone(),
            AuthorizationParameters = options.AuthorizationParameters?.ToDictionary(StringComparer.Ordinal),
            ForwardedAuthorizationParameters = options.ForwardedAuthorizationParameters.ToArray()
        };
        pinnedMaxAge = ValidateParameters(this.options);
        if (options.RefreshSkew < TimeSpan.Zero || options.RotatedCookieGrace < TimeSpan.Zero || options.MaxRotatedCookies <= 0)
            throw new ArgumentException("Invalid session refresh limits.", nameof(options));
        if (options.Proxy != null) ConfigureProxy(options.Proxy);
        cookieName = options.Cookie.Resolve("oauth2_session");
        LoginCookie = options.Cookie with { Name = null, SameSite = BffSameSite.Lax };
        if (options.LoginStateLifetime < TimeSpan.FromMilliseconds(1) || options.LoginStateLifetime > TimeSpan.FromDays(400))
            throw new ArgumentOutOfRangeException(nameof(options));
        loginName = LoginCookie.Resolve("oauth2_login_state");
        if (cookieName == loginName || options.CookiePending?.CookieName is { } n && (n == cookieName || n == loginName)) throw new ArgumentException("Cookie names must be distinct.", nameof(options));
        callback = new(options.Origin, Paths.Callback);
        binding = options.SessionBinding ?? Pkce.GenerateVerifier();
        pending = options.Pending ?? new MemoryAuthRequestStorage(options.Clock, shared: true, lifetime: options.AuthRequestLifetime);
        discovery = options.DiscoveryCache ?? new MemoryDiscoveryCache(options.Clock);
        keyOwner = Client(pending, new(), new());
    }
    private DirectClient Client(IAuthRequestStorage storage, MemoryTokenStorage tokens, MemoryRefreshTokenStorage refresh) => new(new()
    {
        KeyOwner = keyOwner,
        AuthRequestLifetime = options.AuthRequestLifetime,
        Issuer = options.Issuer,
        ClientId = options.ClientId,
        ClientSecret = options.ClientSecret,
        AuthenticationMethod = options.AuthenticationMethod,
        IdTokenAlgorithms = options.IdTokenAlgorithms,
        IdTokenKeys = options.IdTokenKeys,
        Scope = options.Scope,
        RedirectUri = callback,
        SessionBinding = binding,
        LoginRandom = options.LoginRandom,
        MaxReturnToLength = options.MaxReturnToLength,
        LegacyMaxAge = pinnedMaxAge,
        DefaultReturnTo = options.DefaultReturnTo,
        Clock = options.Clock,
        DiscoveryCache = discovery,
        TrustedHttpClient = options.TrustedHttpClient,
        AllowInsecureEndpoints = options.AllowInsecureEndpoints,
        AuthRequestStorage = storage,
        TokenStorage = tokens,
        RefreshTokenStorage = refresh
    });
    private static Presence<long> ValidateParameters(BffOptions options)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Check(string name)
        {
            if (string.IsNullOrEmpty(name) || !seen.Add(name) ||
                name.Equals("response_mode", StringComparison.OrdinalIgnoreCase) ||
                (!name.Equals("scope", StringComparison.OrdinalIgnoreCase) && !DirectClient.AcceptsParameter(name)))
                throw new ArgumentException("Invalid, conflicting or reserved authorization parameter.", nameof(options));
        }
        var age = Presence<long>.Null;
        if (options.AuthorizationParameters != null)
            foreach (var (name, value) in options.AuthorizationParameters)
            {
                Check(name);
                ArgumentNullException.ThrowIfNull(value);
                if (name.Equals("scope", StringComparison.OrdinalIgnoreCase) && options.Scope != null)
                    throw new ArgumentException("Specify a fixed scope only once.", nameof(options));
                if (name.Equals("scope", StringComparison.OrdinalIgnoreCase) && value.Length > 0) _ = Scope.Parse(value);
                if (name.Equals("max_age", StringComparison.OrdinalIgnoreCase))
                    age = Presence<long>.FromValue(ProtocolText.ParseNonNegativeInteger(value) ??
                        throw new ArgumentException("Expected a nonnegative max_age.", nameof(options)));
            }
        foreach (var name in options.ForwardedAuthorizationParameters)
        {
            Check(name);
            if (name.Equals("max_age", StringComparison.OrdinalIgnoreCase) || name.Equals("acr_values", StringComparison.OrdinalIgnoreCase))
                throw new ArgumentException("Pin authentication controls in AuthorizationParameters.", nameof(options));
        }
        return age;
    }

    internal (Scope? Scope, Dictionary<string, string> Extra) LoginParameters(Uri url)
    {
        Scope? scope = null;
        var extra = new Dictionary<string, string>(StringComparer.Ordinal);
        void Add(string key, string value)
        {
            var folded = key.ToUpperInvariant();
            if (folded == "SCOPE")
            {
                if (value.Length > 0) scope = Scope.Parse(value);
            }
            else extra.Add(folded switch { "PROMPT" => "prompt", "MAX_AGE" => "max_age", "ACR_VALUES" => "acr_values", _ => key }, value);
        }
        if (options.AuthorizationParameters != null)
            foreach (var (name, value) in options.AuthorizationParameters) Add(name, value);
        foreach (var name in options.ForwardedAuthorizationParameters)
            if (Query(url, name) is { } value) Add(name, value);
        return (scope, extra);
    }

    private static bool Safe(string? value) => value != null && RedirectUris.SafeReturnTo(value) == value;
    private string Destination(string? value) => RedirectUris.SafeReturnTo(value, options.DefaultReturnTo, options.MaxReturnToLength);

    /// <summary>Resumes a local authorization request after sign-in. Before the first successful login redirect,
    /// starts a fresh login at the configured route because the issuer endpoint is still unknown.</summary>
    public string LoginContinuation(string? returnTo) =>
        RedirectUris.LoginContinuation(returnTo, Volatile.Read(ref authorizationEndpoint), Paths.Login, options.DefaultReturnTo, options.MaxReturnToLength);

    private static string Hash(string value) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    private static string? Query(Uri url, string name)
    {
        var values = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(url.Query.TrimStart('?'))).Where(x => x.Key == name).Take(2).ToArray();
        return values.Length == 1 ? values[0].Value : null;
    }
    private static HttpResponseMessage Json(JsonObject body, HttpStatusCode status = HttpStatusCode.OK)
    {
        var result = new HttpResponseMessage(status) { Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json") };
        result.Headers.Vary.Add("Cookie");
        result.Headers.CacheControl = new() { NoStore = true };
        return result;
    }
    private HttpResponseMessage CsrfHeaderError() => Json(new()
    {
        ["error"] = "csrf_validation_failed",
        ["error_description"] = $"Send the {CsrfHeaderName} header. See https://www.udibo.com/docs/oauth2/csharp/guides/add-sign-in"
    }, HttpStatusCode.Forbidden);
    private static HttpResponseMessage Error(string code = "invalid_request", HttpStatusCode status = HttpStatusCode.BadRequest) => Json(new() { ["error"] = code }, status);
    private static HttpResponseMessage Redirect(HttpResponseMessage response, Uri location)
    {
        response.StatusCode = HttpStatusCode.Found;
        response.Headers.Vary.Add("Cookie");
        response.Headers.Location = location;
        response.Headers.CacheControl = new() { NoStore = true };
        return response;
    }
    private Secret? Cookie(HttpRequestMessage request)
    {
        string? value = BffCookies.Read(request, cookieName);
        return value is null or "" or Secret.Placeholder ? null : new(value);
    }
    private bool MissingCsrf(HttpRequestMessage request, Secret? cookie) => options.CsrfEnabled && cookie is not null &&
        (!request.Headers.TryGetValues(options.CsrfHeader, out var values) || !values.Any(v => !string.IsNullOrWhiteSpace(v) && (options.CsrfValue == null || options.CsrfValue == v)));
    /// <summary>Read the same profile and expiry information as the session route for private, uncached server rendering.</summary>
    public async Task<BffSessionState> ReadSessionAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        return new(await ReadAsync(Cookie(request), cancellationToken).ConfigureAwait(false), Paths.Logout, options.Clock);
    }
    private async Task<SessionData?> ReadAsync(Secret? cookie, CancellationToken ct)
    {
        if (cookie is null) return null;
        var data = await options.Sessions.ReadAsync(cookie, ct).ConfigureAwait(false);
        if (Shared || data == null) return data;
        var age = options.Clock.GetUtcNow().ToUnixTimeMilliseconds() - data.CreatedAt.ToUnixTimeMilliseconds();
        if (age >= 0 && age <= options.SessionMaxAge.TotalMilliseconds) return data;
        await DestroyAsync(cookie, ct).ConfigureAwait(false);
        return null;
    }

    /// <summary>Handle login, callback and browser session requests. The caller owns the returned response.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Translate application failures exactly once at the HTTP boundary.")]
    public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RequestUri is not { IsAbsoluteUri: true } url) throw new ArgumentException("Expected an absolute request target.", nameof(request));
        try
        {
            // Check the original target before Uri normalization can move a request out of the proxy mount.
            if (BffProxyUrl.Resolve(options.Origin, url.OriginalString, null) == null) return Error();
            if (url.AbsolutePath == Paths.Logout && (request.Method == HttpMethod.Get || request.Method == HttpMethod.Post))
                return await LogoutAsync(request, url, cancellationToken).ConfigureAwait(false);
            if (url.AbsolutePath == Paths.Backchannel && request.Method == HttpMethod.Post && options.BackchannelLogout is { } receiver)
                return await BackchannelAsync(request, receiver, cancellationToken).ConfigureAwait(false);
            if (request.Method == HttpMethod.Get && (url.AbsolutePath == Paths.Login || url.AbsolutePath == Paths.Callback))
                return await SignInAsync(request, url, cancellationToken).ConfigureAwait(false);
            if (request.Method == HttpMethod.Get && url.AbsolutePath == Paths.Session)
            {
                var cookie = Cookie(request);
                if (MissingCsrf(request, cookie)) return CsrfHeaderError();
                var data = await ReadAsync(cookie, cancellationToken).ConfigureAwait(false);
                var state = new BffSessionState(data, Paths.Logout, options.Clock);
                var result = Json(JsonSerializer.SerializeToNode(state, BffJsonContext.Default.BffSessionState)!.AsObject());
                if (!Shared && data == null && cookie is not null) BffCookies.Write(result, cookieName, options.Cookie, null, null);
                return result;
            }
            if (options.Proxy is { } proxy && (url.AbsolutePath == proxy.Prefix || url.AbsolutePath.StartsWith(proxy.Prefix + "/", StringComparison.Ordinal)))
                return await ProxyAsync(request, url, proxy, cancellationToken).ConfigureAwait(false);
            return new(HttpStatusCode.NotFound);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
        catch (Exception ex) { return OAuth2Exception.FromException(ex, cancellationToken).ToResponse(); }
    }
    // Strict session cookies do not accompany the issuer's callback. Bind the
    // replacement to the exact pending logins so another tab can retire it.
    private SealKey ReplacementKey(List<string> hashes) =>
        SealKey.Derive(binding, "bff-session:" + options.Origin.OriginalString + ":" + string.Join('.', hashes));

    internal Secret? Recorded(string[] parts, List<string> hashes)
    {
        if (Shared || options.Cookie.SameSite != BffSameSite.Strict || parts.LastOrDefault() is not { Length: > 1 and <= 2100 } last || last[0] != '~') return null;
        using var key = ReplacementKey(hashes);
        var bytes = key.Unseal(last[1..]);
        if (bytes == null) return null;
        try { return new(Encoding.UTF8.GetString(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal void WritePending(HttpResponseMessage response, List<string> hashes, Secret? session)
    {
        if (hashes.Count > 3) hashes.RemoveRange(0, hashes.Count - 3);
        string value = string.Join('.', hashes);
        if (!Shared && value.Length > 0 && options.Cookie.SameSite == BffSameSite.Strict && options.Sessions is not EncryptedCookieSessionStore &&
            session is not null && session.Expose().Length <= 512)
        {
            using var key = ReplacementKey(hashes);
            var bytes = Encoding.UTF8.GetBytes(session.Expose());
            try { value += ".~" + key.Seal(bytes).Expose(); }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        BffCookies.Write(response, loginName, LoginCookie, value.Length == 0 ? null : new Secret(value), options.LoginStateLifetime);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "The callback boundary maps session and hook failures to fixed local errors after checking cancellation.")]
    private async Task<HttpResponseMessage> SignInAsync(HttpRequestMessage request, Uri url, CancellationToken ct)
    {
        HttpResponseMessage? response = new();
        try
        {
            var storage = options.CookiePending?.ForRequest(request, response) ?? pending;
            var refresh = new MemoryRefreshTokenStorage();
            var client = Client(storage, new(), refresh);
            var parts = (BffCookies.Read(request, loginName) ?? "").Split('.');
            var hashes = parts.Where(x => x.Length == 43 && x.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_')).TakeLast(3).ToList();
            var previous = Cookie(request);
            var recorded = Recorded(parts, hashes);
            Uri location;
            if (url.AbsolutePath == Paths.Login)
            {
                var parameters = LoginParameters(url);
                var login = await client.LoginAsync(new()
                {
                    ExtraParameters = parameters.Extra,
                    Scope = parameters.Scope,
                    ScopeForwarded = options.ForwardedAuthorizationParameters.Contains("scope", StringComparer.OrdinalIgnoreCase),
                    ReplacesSession = !Shared && options.Sessions is not EncryptedCookieSessionStore && previous?.Expose().Length <= 512 ? previous : null,
                    ReturnTo = Destination(Query(url, "return_to"))
                }, ct).ConfigureAwait(false);
                hashes.Add(Hash(login.State));
                location = login.Url;
                Volatile.Write(ref authorizationEndpoint, new Uri(location.GetLeftPart(UriPartial.Path)));
            }
            else
            {
                if (Query(url, "state") is not { Length: > 0 } state || !hashes.Remove(Hash(state)))
                    return await CallbackErrorAsync(request, response, new(ErrorCode.InvalidRequest, "State was not started in this browser."), ct).ConfigureAwait(false);
                AuthorizationCallbackResult result;
                try { result = await client.HandleAuthorizationCallbackAsync(new Uri(callback.OriginalString + url.Query, UriKind.Absolute), ct).ConfigureAwait(false); }
                catch (UpstreamOAuth2Exception e)
                {
                    string code = e.Code.ToString();
                    if (e.RequiresFreshLogin) code = "login_required";
                    else if (Query(url, "error") == null) code = e.Code == ErrorCode.InvalidRequest ? "invalid_request" : "invalid_grant";
                    else if (code is not ("invalid_request" or "unauthorized_client" or "access_denied" or "unsupported_response_type" or "invalid_scope" or "server_error" or "temporarily_unavailable" or "interaction_required" or "login_required" or "account_selection_required" or "consent_required" or "invalid_target" or "invalid_request_uri" or "invalid_request_object" or "request_not_supported" or "request_uri_not_supported" or "registration_not_supported")) code = "invalid_request";
                    var description = e.RequiresFreshLogin ? "A fresh sign-in is required." :
                        Query(url, "error") != null ? "The authorization server refused the sign-in." :
                        code == "invalid_request" ? "Invalid authorization response." : "Code exchange failed.";
                    WritePending(response, hashes, recorded);
                    return await CallbackErrorAsync(request, response, new(ErrorCode.Parse(code), description) { Cause = Query(url, "error") == null ? e : null }, ct).ConfigureAwait(false);
                }
                try
                {
                    var data = await SessionAsync(result.Tokens, await refresh.GetAsync(ct).ConfigureAwait(false), ct).ConfigureAwait(false);
                    if (Shared)
                    {
                        var updated = previous is null
                            ? await options.Sessions.CreateAsync(data, ct).ConfigureAwait(false)
                            : await options.Sessions.UpdateAsync(previous, data, ct).ConfigureAwait(false);
                        if (updated.Expose().Length == 0) throw new InvalidOperationException("Expected a session cookie.");
                        if (previous is null || !updated.Matches(previous))
                        {
                            var size = cookieName.Length + 1 + Uri.EscapeDataString(updated.Expose()).Length;
                            if (size > 3900)
                            {
                                await DestroyAsync(updated, CancellationToken.None).ConfigureAwait(false);
                                throw new SessionCookieTooLargeException(size, 3900);
                            }
                            BffCookies.Write(response, cookieName, options.Cookie, updated, options.SharedCookieMaxAge);
                        }
                    }
                    else
                    {
                        var fresh = await options.Sessions.CreateAsync(data, ct).ConfigureAwait(false);
                        if (fresh.Expose() is "" or Secret.Placeholder || previous is not null && fresh.Matches(previous) ||
                            recorded is not null && fresh.Matches(recorded) || result.ReplacesSession is not null && fresh.Matches(result.ReplacesSession)) throw new InvalidOperationException("Expected a fresh session.");
                        try
                        {
                            var size = cookieName.Length + 1 + Uri.EscapeDataString(fresh.Expose()).Length;
                            if (size > 3900) throw new SessionCookieTooLargeException(size, 3900);
                            if (previous is not null) await DestroyAsync(previous, ct).ConfigureAwait(false);
                            if (result.ReplacesSession is { } old && (previous is null || !previous.Matches(old)))
                                await DestroyAsync(old, ct).ConfigureAwait(false);
                            if (recorded is not null && (previous is null || !previous.Matches(recorded)) &&
                                (result.ReplacesSession is null || !result.ReplacesSession.Matches(recorded)))
                                await DestroyAsync(recorded, ct).ConfigureAwait(false);
                            recorded = fresh;
                        }
                        catch
                        {
                            await DestroyAsync(fresh, CancellationToken.None).ConfigureAwait(false);
                            throw;
                        }
                        BffCookies.Write(response, cookieName, options.Cookie, fresh, options.SessionMaxAge);
                    }
                    location = new(options.Origin, Destination(result.ReturnTo));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception cause)
                {
                    ct.ThrowIfCancellationRequested();
                    WritePending(response, hashes, recorded);
                    BffCallbackError error = cause is SessionCookieTooLargeException
                        ? new(ErrorCode.ServerError, "The session is too large to store in a cookie.")
                        : new(ErrorCode.InvalidGrant, "Code exchange failed.");
                    return await CallbackErrorAsync(request, response, error with { Cause = cause }, ct).ConfigureAwait(false);
                }
            }
            WritePending(response, hashes, recorded);
            var answer = Redirect(response, location);
            response = null;
            return answer;
        }
        finally { response?.Dispose(); }
    }
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "The caller owns the completed response. The finally block disposes it if header processing fails.")]
    private async Task<HttpResponseMessage> CallbackErrorAsync(HttpRequestMessage request, HttpResponseMessage pendingResponse,
        BffCallbackError error, CancellationToken ct)
    {
        HttpResponseMessage? answer = options.OnCallbackErrorAsync == null
            ? Json(new() { ["error"] = error.Code.ToString(), ["error_description"] = error.Description }, HttpStatusCode.BadRequest)
            : await options.OnCallbackErrorAsync(request, error, ct).ConfigureAwait(false);
        try
        {
            answer.Headers.CacheControl = new() { NoStore = true };
            if (!answer.Headers.Vary.Contains("Cookie")) answer.Headers.Vary.Add("Cookie");
            if (pendingResponse.Headers.TryGetValues("Set-Cookie", out var cookies))
                answer.Headers.TryAddWithoutValidation("Set-Cookie", cookies);
            var completed = answer;
            answer = null;
            return completed;
        }
        finally { answer?.Dispose(); }
    }

    private async Task<SessionData> SessionAsync(TokenBundle tokens, Secret? refresh, CancellationToken ct)
    {
        var claims = DirectClient.OriginalClaims(tokens.IdToken);
        var profile = claims.HasValue ? JsonNode.Parse(claims.Value.GetRawText())!.AsObject() : null;
        var subject = (string?)profile?["sub"];
        var sid = profile?["sid"] is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;
        var issuer = (string?)profile?["iss"];
        return new(tokens, options.Clock.GetUtcNow())
        {
            RefreshToken = refresh,
            Sid = sid is null ? null : new(sid),
            Subject = subject,
            Issuer = issuer,
            User = options.ResolveUserAsync == null ? profile : await options.ResolveUserAsync(tokens, profile, ct).ConfigureAwait(false)
        };
    }
}
