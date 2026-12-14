using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Authentication scheme for a client-held access credential.</summary>
/// <example><code>
/// static bool RequiresProof(TokenBundle tokens) =&gt; tokens.TokenType == TokenScheme.DPoP;
/// </code></example>
public enum TokenScheme
{
    /// <summary>Bearer presentation under RFC 6750.</summary>
    Bearer,
    /// <summary>Sender-constrained presentation with a fresh proof under RFC 9449.</summary>
    DPoP
}

/// <summary>Client-side access and identity credentials. Store refresh credentials separately.</summary>
/// <example><code>
/// static bool RequiresProof(TokenBundle tokens) =&gt; tokens.TokenType == TokenScheme.DPoP;
/// </code></example>
public sealed class TokenBundle
{
    /// <summary>Wraps a nonempty access credential for the specified presentation scheme.</summary>
    public TokenBundle(Secret accessToken, TokenScheme tokenType)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        if (accessToken.Expose().Length == 0) throw new ArgumentException("Missing access credential.", nameof(accessToken));
        if (tokenType is not (TokenScheme.Bearer or TokenScheme.DPoP)) throw new ArgumentOutOfRangeException(nameof(tokenType));
        AccessToken = accessToken;
        TokenType = tokenType;
    }
    /// <summary>Access credential sent to the resource server.</summary>
    public Secret AccessToken { get; }
    /// <summary>Required authorization scheme.</summary>
    public TokenScheme TokenType { get; }
    /// <summary>First instant when the credential is expired. Null if the response omitted a lifetime.</summary>
    public DateTimeOffset? AccessTokenExpiresAt { get; init; }
    /// <summary>Scope returned by the issuer.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Optional ID token. The client must verify it before storage.</summary>
    public Secret? IdToken
    {
        get; init
        {
            if (value is not null && value.Expose().Length == 0) throw new ArgumentException("Missing ID token.", nameof(value));
            field = value;
        }
    }
    /// <summary>Returns the explicit persistence form. Protect its encoded contents at rest.</summary>
    public StoredTokenBundle ToStored() => new(this);
}

/// <summary>Persistable token bundle with explicit credential disclosure.</summary>
/// <example><code>
/// static TokenBundle Load(StoredTokenBundle stored) =&gt; stored.Restore();
/// </code></example>
public sealed class StoredTokenBundle
{
    private readonly TokenBundle bundle;
    internal StoredTokenBundle(TokenBundle bundle) => this.bundle = bundle;
    /// <summary>Returns the immutable bundle with wrapped credentials.</summary>
    public TokenBundle Restore() => bundle;
    /// <summary>Returns a new storage object containing raw credentials. Never log this data.</summary>
    public JsonObject ExposeJson()
    {
        var result = new JsonObject { ["accessToken"] = bundle.AccessToken.Expose(), ["tokenType"] = bundle.TokenType.ToString() };
        if (bundle.IdToken is { } identity) result["idToken"] = identity.Expose();
        if (bundle.Scope != null) result["scope"] = bundle.Scope.ToString();
        if (bundle.AccessTokenExpiresAt is { } expiry) result["accessTokenExpiresAt"] = expiry.ToUnixTimeMilliseconds();
        return result;
    }
    /// <summary>Restores trusted, integrity-protected storage. This method does not verify tokens issued by a remote server.</summary>
    public static StoredTokenBundle FromJson(JsonObject value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Options?.PropertyNameCaseInsensitive == true) throw new JsonException("Case-sensitive storage required.");
        string Read(string name) => value[name] is JsonValue item && item.TryGetValue<string>(out var field) ? field : throw new JsonException("Invalid credential field.");
        var scheme = Read("tokenType") switch
        {
            "Bearer" => TokenScheme.Bearer,
            "DPoP" => TokenScheme.DPoP,
            _ => throw new JsonException("Unsupported authorization scheme.")
        };
        DateTimeOffset? expiry = null;
        if (value["accessTokenExpiresAt"] is { } node)
        {
            if (node is not JsonValue number) throw new JsonException("Invalid token expiry.");
            if (!number.TryGetValue<long>(out var milliseconds))
            {
                if (!number.TryGetValue<int>(out var small)) throw new JsonException("Invalid token expiry.");
                milliseconds = small;
            }
            expiry = DateTimeOffset.FromUnixTimeMilliseconds(milliseconds);
        }
        return new(new TokenBundle(new(Read("accessToken")), scheme)
        {
            IdToken = value["idToken"] is null ? null : new(Read("idToken")),
            Scope = value["scope"] is null ? null : Scope.Parse(Read("scope")),
            AccessTokenExpiresAt = expiry
        });
    }
}

/// <summary>Access and ID token storage for one signed-in session.</summary>
/// <example><code>
/// static Task&lt;TokenBundle?&gt; LoadAsync(ITokenStorage store) =&gt; store.GetAsync();
/// </code></example>
public interface ITokenStorage
{
    /// <summary>Returns the current bundle, including expired credentials, or null.</summary>
    Task<TokenBundle?> GetAsync(CancellationToken cancellationToken = default);
    /// <summary>Replaces the stored bundle atomically.</summary>
    Task SetAsync(TokenBundle value, CancellationToken cancellationToken = default);
    /// <summary>Removes the bundle.</summary>
    Task ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>Separate refresh credential storage for one signed-in session.</summary>
/// <example><code>
/// static Task&lt;Secret?&gt; LoadAsync(IRefreshTokenStorage store) =&gt; store.GetAsync();
/// </code></example>
public interface IRefreshTokenStorage
{
    /// <summary>Returns the current credential or null.</summary>
    Task<Secret?> GetAsync(CancellationToken cancellationToken = default);
    /// <summary>Replaces the credential atomically.</summary>
    Task SetAsync(Secret value, CancellationToken cancellationToken = default);
    /// <summary>Removes the credential.</summary>
    Task ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>Thread-safe, process-local bundle storage. Use one instance per session.</summary>
/// <example><code>
/// static ITokenStorage ForTests() =&gt; new MemoryTokenStorage();
/// </code></example>
public sealed class MemoryTokenStorage : ITokenStorage
{
    private volatile StoredTokenBundle? stored;
    /// <inheritdoc/>
    public Task<TokenBundle?> GetAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(stored?.Restore());
    }
    /// <inheritdoc/>
    public Task SetAsync(TokenBundle value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(value);
        cancellationToken.ThrowIfCancellationRequested();
        stored = value.ToStored();
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        stored = null;
        return Task.CompletedTask;
    }
}

/// <summary>Thread-safe, process-local refresh storage. Use one instance per session.</summary>
/// <example><code>
/// static IRefreshTokenStorage ForTests() =&gt; new MemoryRefreshTokenStorage();
/// </code></example>
public sealed class MemoryRefreshTokenStorage : IRefreshTokenStorage
{
    private volatile Secret? stored;
    /// <inheritdoc/>
    public Task<Secret?> GetAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(stored);
    }
    /// <inheritdoc/>
    public Task SetAsync(Secret value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(value);
        cancellationToken.ThrowIfCancellationRequested();
        if (value.Expose().Length == 0) throw new ArgumentException("Missing refresh credential.", nameof(value));
        stored = value;
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task ClearAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        stored = null;
        return Task.CompletedTask;
    }
}
