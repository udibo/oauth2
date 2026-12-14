using System.Buffers.Text;
using System.Security.Cryptography;

namespace Udibo.OAuth2;

/// <summary>Sender binding for a DPoP proof key.</summary>
/// <example><code>
/// static TokenConfirmation Bind(DpopKey key) =&gt; new(key.Thumbprint);
/// </code></example>
public sealed record TokenConfirmation
{
    /// <summary>Creates a confirmation with a nonempty SHA-256 key thumbprint.</summary>
    public TokenConfirmation(string jkt)
    {
        ArgumentException.ThrowIfNullOrEmpty(jkt);
        Jkt = jkt;
    }
    /// <summary>RFC 7638 public key thumbprint.</summary>
    public string Jkt { get; }
}

/// <summary>Optional claims attached to issued access tokens.</summary>
/// <param name="Actor">Delegation chain.</param>
/// <param name="Confirmation">Required proof of possession key.</param>
/// <example><code>
/// static AccessTokenExtensions Delegated(string subject, string clientId) =&gt;
///     new(Actor: new ActorClaim(subject, clientId));
/// </code></example>
public sealed record AccessTokenExtensions(ActorClaim? Actor = null, TokenConfirmation? Confirmation = null);

/// <summary>Inputs for the access token generator after policy resolution.</summary>
/// <example><code>
/// static Task&lt;Secret&gt; GenerateAsync(ITokenGenerator&lt;IClient, IUser&gt; generator, AccessTokenRequest&lt;IClient, IUser&gt; request) =&gt;
///     generator.GenerateAccessTokenAsync(request);
/// </code></example>
public sealed class AccessTokenRequest<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Checks the subject identifiers before issuance.</summary>
    public AccessTokenRequest(TClient client, TUser? user)
    {
        _ = Subjects.Resolve(client, user);
        Client = client;
        User = user;
    }
    /// <summary>Receiving client.</summary>
    public TClient Client { get; }
    /// <summary>Resource owner or null for the client itself.</summary>
    public TUser? User { get; }
    /// <summary>Final authorized scope.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Authentication evidence carried by the grant.</summary>
    public AuthenticationContext? AuthenticationContext { get; init; }
    /// <summary>First invalid instant, or null for a token without time expiry.</summary>
    public DateTimeOffset? ExpiresAt { get; init; }
    /// <summary>Exact accepted resource.</summary>
    public string? Resource { get; init; }
    /// <summary>Optional actor and proof key.</summary>
    public AccessTokenExtensions Extensions { get; init => field = value ?? throw new ArgumentNullException(nameof(value)); } = new();
}

/// <summary>Inputs for a refresh token generator.</summary>
/// <example><code>
/// static Task&lt;Secret&gt; GenerateAsync(ITokenGenerator&lt;IClient, IUser&gt; generator, RefreshTokenRequest&lt;IClient, IUser&gt; request) =&gt;
///     generator.GenerateRefreshTokenAsync(request);
/// </code></example>
public sealed class RefreshTokenRequest<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Requires a client and a separate user.</summary>
    public RefreshTokenRequest(TClient client, TUser user, Scope? scope = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        _ = Subjects.Resolve(client, user);
        Client = client;
        User = user;
        Scope = scope;
    }
    /// <summary>Client bound to the token.</summary>
    public TClient Client { get; }
    /// <summary>Approving user.</summary>
    public TUser User { get; }
    /// <summary>Scope retained by the refresh token.</summary>
    public Scope? Scope { get; }
}

/// <summary>Creates fresh credentials without persisting them.</summary>
/// <example><code>
/// static ITokenGenerator&lt;IClient, IUser&gt; RandomTokens() =&gt; new OpaqueTokenGenerator&lt;IClient, IUser&gt;();
/// </code></example>
public interface ITokenGenerator<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Creates one access credential for this request. A signed generator must use Resource as the exclusive audience when supplied, honor the clamped ExpiresAt deadline, and emit act and cnf for supplied extensions.</summary>
    Task<Secret> GenerateAccessTokenAsync(AccessTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default);
    /// <summary>Creates one refresh credential for this request.</summary>
    Task<Secret> GenerateRefreshTokenAsync(RefreshTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default);
}

/// <summary>Generates opaque, unpadded base64url credentials with 256 random bits each.</summary>
/// <example><code>
/// static ITokenGenerator&lt;IClient, IUser&gt; RandomTokens() =&gt; new OpaqueTokenGenerator&lt;IClient, IUser&gt;();
/// </code></example>
public sealed class OpaqueTokenGenerator<TClient, TUser> : ITokenGenerator<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <inheritdoc/>
    public Task<Secret> GenerateAccessTokenAsync(AccessTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Generate(cancellationToken);
    }
    /// <inheritdoc/>
    public Task<Secret> GenerateRefreshTokenAsync(RefreshTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        return Generate(cancellationToken);
    }
    private static Task<Secret> Generate(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Span<byte> material = stackalloc byte[32];
        try { RandomNumberGenerator.Fill(material); return Task.FromResult(new Secret(Base64Url.EncodeToString(material))); }
        finally { CryptographicOperations.ZeroMemory(material); }
    }
}
