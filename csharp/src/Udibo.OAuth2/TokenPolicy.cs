namespace Udibo.OAuth2;

/// <summary>Decision made by an issuance policy. Treat unrecognized results as refusals.</summary>
/// <example><code>
/// static ScopeDecision Deny() =&gt; new ScopeDecision.Reject();
/// </code></example>
#pragma warning disable CA1034 // Qualify each short case name with its decision type.
public abstract record ScopeDecision
{
    // A record's protected copy constructor can bypass a private constructor.
    // Only types in this assembly can implement this abstract member.
    private protected abstract string CaseName { get; }
    /// <summary>Returns the case name without credential, scope or error details.</summary>
    public sealed override string ToString() => CaseName;

    private ScopeDecision() { }
    /// <summary>Keep exactly the scope requested, including absence.</summary>
    /// <example><code>
    /// static bool IsAccept(ScopeDecision decision) =&gt; decision is ScopeDecision.Accept;
    /// </code></example>
    public sealed record Accept : ScopeDecision
    {
        private protected override string CaseName => nameof(Accept);
    }
    /// <summary>Refuse the requested scope with invalid_scope.</summary>
    /// <example><code>
    /// static bool IsReject(ScopeDecision decision) =&gt; decision is ScopeDecision.Reject;
    /// </code></example>
    public sealed record Reject : ScopeDecision
    {
        private protected override string CaseName => nameof(Reject);
    }
    /// <summary>Replace the request with an explicit permitted scope.</summary>
    /// <example><code>
    /// static bool IsGrant(ScopeDecision decision) =&gt; decision is ScopeDecision.Grant;
    /// </code></example>
    public sealed record Grant : ScopeDecision
    {
        private protected override string CaseName => nameof(Grant);
        /// <summary>Creates a grant. An explicitly empty scope remains distinct from absence.</summary>
        public Grant(Scope scope)
        {
            ArgumentNullException.ThrowIfNull(scope);
            Scope = scope;
        }
        /// <summary>Scopes the issuer permits.</summary>
        public Scope Scope { get; }
    }
}

#pragma warning restore CA1034
/// <summary>Decides scope and lifetimes independently of token generation and persistence.</summary>
/// <example><code>
/// static ITokenPolicy&lt;IClient, IUser&gt; Policy(TimeProvider clock) =&gt;
///     new DefaultTokenPolicy&lt;IClient, IUser&gt;(clock, accessLifetime: TimeSpan.FromMinutes(10));
/// </code></example>
public interface ITokenPolicy<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Applies the issuer's scope vocabulary and any scope expansion.</summary>
    Task<ScopeDecision> AcceptedScopeAsync(TClient client, TUser? user, Scope? scope, CancellationToken cancellationToken = default);
    /// <summary>Access token deadline or null for no expiry.</summary>
    Task<DateTimeOffset?> AccessTokenExpiresAtAsync(TClient client, TUser? user, Scope? scope, CancellationToken cancellationToken = default);
    /// <summary>Sliding refresh deadline or null for no expiry.</summary>
    Task<DateTimeOffset?> RefreshTokenExpiresAtAsync(TClient client, TUser user, Scope? scope, CancellationToken cancellationToken = default);
    /// <summary>Absolute refresh family deadline anchored at first issuance, or null without a family cap. Clamp both deadlines when capped. Records without a family anchor remain uncapped.</summary>
    Task<DateTimeOffset?> RefreshTokenFamilyExpiresAtAsync(TClient client, TUser? user, DateTimeOffset familyCreatedAt, Scope? scope, CancellationToken cancellationToken = default);
}

/// <summary>Accepts requested scopes unchanged. Defaults to one-hour access and fourteen-day refresh tokens.
/// Supply a restrictive policy when the application limits grants by scope.</summary>
/// <example><code>
/// static ITokenPolicy&lt;IClient, IUser&gt; Policy(TimeProvider clock) =&gt;
///     new DefaultTokenPolicy&lt;IClient, IUser&gt;(clock, accessLifetime: TimeSpan.FromMinutes(10));
/// </code></example>
public sealed class DefaultTokenPolicy<TClient, TUser> : ITokenPolicy<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private readonly TimeProvider clock;
    private readonly TimeSpan access;
    private readonly TimeSpan refresh;
    private readonly TimeSpan? maximum;
    /// <summary>Configures sliding lifetimes and an optional absolute cap, all at least one millisecond to survive storage at millisecond precision.</summary>
    public DefaultTokenPolicy(TimeProvider? clock = null, TimeSpan? accessLifetime = null, TimeSpan? refreshLifetime = null, TimeSpan? familyLifetime = null)
    {
        this.clock = clock ?? TimeProvider.System;
        access = accessLifetime ?? TimeSpan.FromSeconds(ProtocolDefaults.AccessTokenLifetime);
        refresh = refreshLifetime ?? TimeSpan.FromSeconds(ProtocolDefaults.RefreshTokenLifetime);
        maximum = familyLifetime;
        if (access < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(accessLifetime));
        if (refresh < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(refreshLifetime));
        if (maximum < refresh) throw new ArgumentOutOfRangeException(nameof(familyLifetime), "The family lifetime cannot be shorter than the refresh lifetime.");
    }

    /// <inheritdoc/>
    public Task<ScopeDecision> AcceptedScopeAsync(TClient client, TUser? user, Scope? scope, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult<ScopeDecision>(new ScopeDecision.Accept());
    }
    /// <inheritdoc/>
    public Task<DateTimeOffset?> AccessTokenExpiresAtAsync(TClient client, TUser? user, Scope? scope, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult<DateTimeOffset?>(clock.GetUtcNow() + access);
    }
    /// <inheritdoc/>
    public Task<DateTimeOffset?> RefreshTokenExpiresAtAsync(TClient client, TUser user, Scope? scope, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentNullException.ThrowIfNull(user);
        return Task.FromResult<DateTimeOffset?>(clock.GetUtcNow() + refresh);
    }
    /// <inheritdoc/>
    public Task<DateTimeOffset?> RefreshTokenFamilyExpiresAtAsync(TClient client, TUser? user, DateTimeOffset familyCreatedAt, Scope? scope, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(familyCreatedAt + maximum);
    }
}
