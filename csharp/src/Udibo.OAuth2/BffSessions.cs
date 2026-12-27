using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Immutable BFF session snapshot. The issuer's subject and session are independent of the application user.</summary>
/// <example><code>
/// static SessionData Restore(StoredSessionData stored) =&gt; stored.Restore();
/// </code></example>
public sealed record SessionData
{
    /// <summary>Start a session at the supplied clock instant.</summary>
    public SessionData(TokenBundle tokens, DateTimeOffset now)
    {
        Tokens = tokens;
        CreatedAt = UpdatedAt = now;
    }
    /// <summary>Access and optional verified identity credentials.</summary>
    public TokenBundle Tokens { get; init => field = value ?? throw new ArgumentNullException(nameof(value)); }
    /// <summary>Refresh credential held by the backend.</summary>
    public Secret? RefreshToken
    {
        get; init
        {
            if (value is not null && value.Expose().Length == 0) throw new ArgumentException("Empty refresh credential.", nameof(value));
            field = value;
        }
    }
    private readonly JsonObject? user;
    private readonly Secret? profileSid;
    /// <summary>Detached application claims with a provider session identifier redacted.</summary>
    public JsonObject? User
    {
        get => user?.DeepClone().AsObject();
        init
        {
            user = value?.DeepClone().AsObject();
            profileSid = null;
            if (user?["sid"] is JsonValue claim && claim.TryGetValue<string>(out var id))
            {
                profileSid = new(id);
                user["sid"] = Secret.Placeholder;
            }
        }
    }
    internal JsonObject? ProfileForTransport()
    {
        var profile = User;
        if (profileSid is not null) profile!["sid"] = profileSid.Expose();
        return profile;
    }
    /// <summary>Verified OpenID Provider session identifier.</summary>
    public Secret? Sid { get; init; }
    /// <summary>Verified OpenID Provider subject.</summary>
    public string? Subject { get; init; }
    /// <summary>Verified OpenID Provider issuer.</summary>
    public string? Issuer { get; init; }
    /// <summary>Time of sign-in.</summary>
    public DateTimeOffset CreatedAt { get; init; }
    /// <summary>Time of the last committed change.</summary>
    public DateTimeOffset UpdatedAt { get; init; }
    /// <summary>Convert to the shared storage representation.</summary>
    public StoredSessionData ToStored() => new(this);
    /// <inheritdoc/>
    public override string ToString() => "SessionData";
}

/// <summary>Explicit persistence boundary for BFF credentials.</summary>
/// <example><code>
/// static SessionData Load(StoredSessionData stored) =&gt; stored.Restore();
/// </code></example>
public sealed class StoredSessionData
{
    private readonly SessionData data;
    internal StoredSessionData(SessionData data) => this.data = data;
    /// <summary>Return the immutable session with wrapped secrets.</summary>
    public SessionData Restore() => data;
    /// <summary>Export raw credentials for protected storage. Do not log the result.</summary>
    public JsonObject ExposeJson()
    {
        var result = new JsonObject { ["tokens"] = data.Tokens.ToStored().ExposeJson(), ["createdAt"] = data.CreatedAt.ToUnixTimeMilliseconds(), ["updatedAt"] = data.UpdatedAt.ToUnixTimeMilliseconds() };
        if (data.RefreshToken is { } refresh) result["refreshToken"] = refresh.Expose();
        if (data.ProfileForTransport() is { } user) result["user"] = user;
        if (data.Sid is not null) result["sid"] = data.Sid.Expose();
        if (data.Subject != null) result["sub"] = data.Subject;
        if (data.Issuer != null) result["iss"] = data.Issuer;
        return result;
    }
    internal static long Milliseconds(JsonNode? node)
    {
        if (node is JsonValue v)
        {
            if (v.TryGetValue<long>(out var n)) return n;
            if (v.TryGetValue<int>(out var small)) return small;
        }
        throw new JsonException("Invalid session time.");
    }
    /// <summary>Read a stored session, ignoring unknown members for forward compatibility.</summary>
    public static StoredSessionData FromJson(JsonObject value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Options?.PropertyNameCaseInsensitive == true) throw new JsonException("Case-sensitive storage required.");
        if (value["tokens"] is not JsonObject tokens || value["user"] is not (null or JsonObject)) throw new JsonException("Malformed session.");
        string? Optional(string name) => value[name] is null ? null : value[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : throw new JsonException("Invalid session field.");
        return new(new(StoredTokenBundle.FromJson(tokens).Restore(), DateTimeOffset.FromUnixTimeMilliseconds(Milliseconds(value["createdAt"])))
        {
            UpdatedAt = DateTimeOffset.FromUnixTimeMilliseconds(Milliseconds(value["updatedAt"])),
            User = value["user"]?.AsObject(),
            Subject = Optional("sub"),
            Issuer = Optional("iss"),
            Sid = Optional("sid") is { } sid ? new(sid) : null,
            RefreshToken = Optional("refreshToken") is { } refresh ? new(refresh) : null
        });
    }
}

/// <summary>Application-owned session persistence. Cookie values are bearer credentials.</summary>
/// <example><code>
/// static Task SignOutAsync(ISessionStore store, Secret cookie) =&gt; store.DestroyAsync(cookie);
/// </code></example>
public interface ISessionStore
{
    /// <summary>Start a fresh session and return its cookie value.</summary>
    Task<Secret> CreateAsync(SessionData data, CancellationToken cancellationToken = default);
    /// <summary>Read an active session or return null.</summary>
    Task<SessionData?> ReadAsync(Secret cookieValue, CancellationToken cancellationToken = default);
    /// <summary>Replace an active session and return the new or unchanged cookie value. Stateful stores must atomically reject missing, revoked or expired sessions with invalid_grant and never recreate them.</summary>
    Task<Secret> UpdateAsync(Secret cookieValue, SessionData data, CancellationToken cancellationToken = default);
    /// <summary>End a session. The caller also clears the browser cookie.</summary>
    Task DestroyAsync(Secret cookieValue, CancellationToken cancellationToken = default);
}

/// <summary>A store with an enforced maximum age.</summary>
/// <example><code>
/// static TimeSpan? Lifetime(IBoundedSessionStore store) =&gt; store.MaxAge;
/// </code></example>
public interface IBoundedSessionStore : ISessionStore
{
    /// <summary>Longest lifetime following issue.</summary>
    TimeSpan MaxAge { get; }
}

/// <summary>Stateless encrypted sessions. MaxAge is a sliding lifetime from each seal, defaulting to 14 days. The BFF can independently bound age from CreatedAt. A copied cookie remains usable until expiry. Use server-side sessions for revocation or coordinated refresh.</summary>
/// <example><code>
/// static EncryptedCookieSessionStore Cookies(Secret key) =&gt; new(key, keyContext: "notes-production");
/// </code></example>
public sealed class EncryptedCookieSessionStore : IBoundedSessionStore, IDisposable
{
    private const string Purpose = "udibo:oauth2:bff:session-cookie:v1";
    private readonly List<SealKey> keys = [];
    private readonly TimeProvider clock;
    /// <summary>Seal with the current secret and accept previous secrets during rotation. Use a distinct application context.</summary>
    public EncryptedCookieSessionStore(Secret secret, string? keyContext = null, IEnumerable<Secret>? previousSecrets = null, TimeProvider? clock = null, TimeSpan? maxAge = null)
    {
        MaxAge = maxAge ?? TimeSpan.FromDays(14);
        if (MaxAge < TimeSpan.FromMilliseconds(1) || MaxAge.Ticks % TimeSpan.TicksPerMillisecond != 0) throw new ArgumentOutOfRangeException(nameof(maxAge));
        this.clock = clock ?? TimeProvider.System;
        try
        {
            keys.Add(BffCookies.Derive(secret, Purpose, keyContext));
            if (previousSecrets != null) foreach (var previous in previousSecrets) keys.Add(BffCookies.Derive(previous, Purpose, keyContext));
        }
        catch { Dispose(); throw; }
    }
    /// <inheritdoc/>
    public TimeSpan MaxAge { get; }
    /// <inheritdoc/>
    public void Dispose() { foreach (var key in keys) key.Dispose(); }
    private Secret Seal(JsonObject envelope)
    {
        using var buffer = new MemoryStream();
        try
        {
            using (var writer = new Utf8JsonWriter(buffer, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping })) envelope.WriteTo(writer);
            return keys[0].Seal(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
        }
        finally { CryptographicOperations.ZeroMemory(buffer.GetBuffer()); }
    }
    /// <summary>Seal a session. Omit the raw ID token if the sealed value would exceed 3,800 characters. Preserve the verified claims.</summary>
    public Task<Secret> CreateAsync(SessionData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(data);
        cancellationToken.ThrowIfCancellationRequested();
        var stored = data.ToStored().ExposeJson();
        var envelope = new JsonObject { ["issuedAt"] = clock.GetUtcNow().ToUnixTimeMilliseconds(), ["data"] = stored };
        var result = Seal(envelope);
        if (result.Expose().Length > 3800 && stored["tokens"]!.AsObject().Remove("idToken")) result = Seal(envelope);
        return Task.FromResult(result);
    }
    /// <inheritdoc/>
    public Task<SessionData?> ReadAsync(Secret cookieValue, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cookieValue);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Open(cookieValue.Expose()));
    }
    private SessionData? Open(string value)
    {
        long now = clock.GetUtcNow().ToUnixTimeMilliseconds();
        foreach (var key in keys)
        {
            if (key.Unseal(value) is not { } bytes) continue;
            try
            {
                if (JsonNode.Parse(bytes, documentOptions: new() { AllowDuplicateProperties = false }) is not JsonObject envelope || envelope["data"] is not JsonObject data) return null;
                long issued = DateTimeOffset.FromUnixTimeMilliseconds(StoredSessionData.Milliseconds(envelope["issuedAt"])).ToUnixTimeMilliseconds();
                if (now - issued > MaxAge.Ticks / TimeSpan.TicksPerMillisecond) return null;
                return StoredSessionData.FromJson(data).Restore();
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or FormatException or JsonException or OverflowException) { return null; }
            finally { CryptographicOperations.ZeroMemory(bytes); }
        }
        return null;
    }
    /// <summary>Issue a fresh encrypted cookie under the current key.</summary>
    public Task<Secret> UpdateAsync(Secret cookieValue, SessionData data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(cookieValue);
        return CreateAsync(data, cancellationToken);
    }
    /// <summary>The caller clears the cookie. No server-side record exists.</summary>
    public Task DestroyAsync(Secret cookieValue, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.CompletedTask;
    }
}
