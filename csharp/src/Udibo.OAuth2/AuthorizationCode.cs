using System.Collections.Immutable;

namespace Udibo.OAuth2;

/// <summary>Authentication information carried from sign-in into a token.</summary>
/// <example><code>
/// static bool HasAuthenticationTime(AuthenticationContext context) =&gt; context.AuthTime is not null;
/// </code></example>
public sealed record AuthenticationContext
{
    /// <summary>Instant of authentication, corresponding to auth_time.</summary>
    public DateTimeOffset? AuthTime { get; init; }
    /// <summary>Authentication context class reference.</summary>
    public string? Acr { get; init; }
    private readonly ImmutableArray<string> amr = [];
    /// <summary>Authentication methods used to verify the user.</summary>
    public ImmutableArray<string> Amr
    {
        get => amr;
        init => amr = value.IsDefault ? throw new ArgumentException("Initialize the methods collection.", nameof(value)) : value;
    }
    /// <inheritdoc/>
    public bool Equals(AuthenticationContext? other) => other != null && AuthTime == other.AuthTime && Acr == other.Acr &&
        Amr.SequenceEqual(other.Amr, StringComparer.Ordinal);
    /// <inheritdoc/>
    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(AuthTime);
        hash.Add(Acr, StringComparer.Ordinal);
        foreach (string method in Amr) hash.Add(method, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}

/// <summary>An RFC 8693 actor and its optional delegation chain.</summary>
/// <example><code>
/// static AccessTokenExtensions Delegated(string subject, string clientId) =&gt;
///     new(Actor: new ActorClaim(subject, clientId));
/// </code></example>
public sealed record ActorClaim
{
    /// <summary>Maximum number of actors including the outermost one.</summary>
    public const int MaxDepth = 8;
    /// <summary>Validates the actor identifiers and the full chain.</summary>
    public ActorClaim(string sub, string clientId, ActorClaim? act = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(sub);
        ArgumentException.ThrowIfNullOrEmpty(clientId);
        int depth = 1;
        for (var next = act; next != null; next = next.Act)
            if (++depth > MaxDepth) throw new ArgumentException("Actor chain exceeds eight levels.", nameof(act));
        Sub = sub;
        ClientId = clientId;
        Act = act;
    }
    /// <summary>Subject of the acting party.</summary>
    public string Sub { get; }
    /// <summary>Client through which the actor acts.</summary>
    public string ClientId { get; }
    /// <summary>Previous actor in the chain.</summary>
    public ActorClaim? Act { get; }
}

/// <summary>A short-lived authorization bound to one client and one resource owner.</summary>
/// <example><code>
/// static Task&lt;AuthorizationCode&lt;IClient, IUser&gt;&gt; SaveAsync(
///     IAuthorizationCodeService&lt;IClient, IUser&gt; codes, AuthorizationCode&lt;IClient, IUser&gt; code) =&gt; codes.SaveAsync(code);
/// </code></example>
public sealed class AuthorizationCode<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Creates a code record, refusing empty codes or ambiguous subjects.</summary>
    public AuthorizationCode(Secret code, DateTimeOffset expiresAt, TClient client, TUser user)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(user);
        if (code.Expose().Length == 0) throw new ArgumentException("Code cannot be empty.", nameof(code));
        _ = Subjects.Resolve(client, user);
        Code = code;
        ExpiresAt = expiresAt;
        Client = client;
        User = user;
    }
    /// <summary>The secret presented during exchange.</summary>
    public Secret Code { get; }
    /// <summary>First instant at which the code is expired.</summary>
    public DateTimeOffset ExpiresAt { get; }
    /// <summary>Client to which the code was issued.</summary>
    public TClient Client { get; }
    /// <summary>Authorizing resource owner.</summary>
    public TUser User { get; }
    /// <summary>Accepted scope, if specified.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Exact spelling of the callback used at authorization.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1056", Justification = "Compare the original redirect spelling.")]
    public string? RedirectUri { get; init; }
    /// <summary>PKCE challenge.</summary>
    public string? Challenge { get; init; }
    /// <summary>Challenge transformation, normally S256.</summary>
    public string? ChallengeMethod { get; init; }
    /// <summary>OIDC replay protection nonce.</summary>
    public string? Nonce { get; init; }
    /// <summary>Details of the user's authentication.</summary>
    public AuthenticationContext? AuthenticationContext { get; init; }
    /// <summary>Exact accepted resource indicator, when enabled.</summary>
    public string? Resource { get; init; }
    /// <summary>RFC 9449 section 10 key thumbprint. Stores must retain it unchanged for bound codes.</summary>
    public string? DpopJkt { get; init; }
    /// <summary>Acting principal, when delegated.</summary>
    public ActorClaim? Actor { get; init; }
}

/// <summary>Issues and stores authorizations. RevokeAsync must atomically remove a single code.</summary>
/// <example><code>
/// static Task&lt;AuthorizationCode&lt;IClient, IUser&gt;&gt; SaveAsync(
///     IAuthorizationCodeService&lt;IClient, IUser&gt; codes, AuthorizationCode&lt;IClient, IUser&gt; code) =&gt; codes.SaveAsync(code);
/// </code></example>
public interface IAuthorizationCodeService<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Generates a fresh unpredictable code.</summary>
    Task<Secret> GenerateCodeAsync(TClient client, TUser user, Scope? scope = null, CancellationToken cancellationToken = default);
    /// <summary>Calculates expiry using the service's time provider.</summary>
    Task<DateTimeOffset> ExpiresAtAsync(TClient client, TUser user, Scope? scope = null, CancellationToken cancellationToken = default);
    /// <summary>Preserves the exact resource, actor, PKCE and authentication context with the authorization.</summary>
    Task<AuthorizationCode<TClient, TUser>> SaveAsync(AuthorizationCode<TClient, TUser> code, CancellationToken cancellationToken = default);
    /// <summary>Looks up a presented code without claiming it. The grant checks expiry.</summary>
    Task<AuthorizationCode<TClient, TUser>?> GetAsync(string code, CancellationToken cancellationToken = default);
    /// <summary>Claims a code. Returns true only for the caller that removed it.</summary>
    Task<bool> RevokeAsync(string code, CancellationToken cancellationToken = default);
}

/// <summary>Reusable generation and lifetime defaults for application-owned authorization code stores.</summary>
/// <example><code>
/// static AuthorizationCodeDefaults ShortLived(TimeProvider clock) =&gt; new(clock, TimeSpan.FromMinutes(2));
/// </code></example>
public sealed class AuthorizationCodeDefaults
{
    private readonly TimeProvider clock;
    private readonly TimeSpan lifetime;

    /// <summary>Use the supplied time provider and a ten-minute default lifetime.</summary>
    public AuthorizationCodeDefaults(TimeProvider? clock = null, TimeSpan? lifetime = null)
    {
        this.clock = clock ?? TimeProvider.System;
        this.lifetime = lifetime ?? TimeSpan.FromSeconds(ProtocolDefaults.AuthorizationCodeLifetime);
        if (this.lifetime < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(lifetime));
    }

    /// <summary>Generate a fresh 256-bit opaque authorization code.</summary>
    public static Task<Secret> GenerateCodeAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Secret.RandomToken());
    }

    /// <summary>Calculate expiry at the time of issuance.</summary>
    public Task<DateTimeOffset> ExpiresAtAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(clock.GetUtcNow() + lifetime);
    }
}
