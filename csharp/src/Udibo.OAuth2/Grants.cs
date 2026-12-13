namespace Udibo.OAuth2;

/// <summary>Issuance settings for custom grants. Use the authorization server's clock and access token limit.</summary>
/// <example><code>
/// static int Budget(GrantSettings settings) =&gt; settings.MaxAccessTokenBytes;
/// </code></example>
public sealed record GrantSettings
{
    /// <summary>Allow refresh credentials for a user without a delegated actor. Disabled by default.</summary>
    public bool AllowRefreshToken { get; init; }
    /// <summary>Source of the refresh family's creation time.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Maximum UTF-8 size of the access credential.</summary>
    public int MaxAccessTokenBytes { get; init; } = ProtocolDefaults.MaxAccessTokenBytes;
}

/// <summary>Shared steps for implementing authorization server extension grants.</summary>
/// <example><code>
/// static Scope? Requested(string? scope) =&gt; Grants.ParseScope(scope);
/// </code></example>
public static class Grants
{
    /// <summary>Parse a grant scope field. Missing and empty values are absent. Invalid syntax raises invalid_scope.</summary>
    public static Scope? ParseScope(string? scope)
    {
        try { return string.IsNullOrEmpty(scope) ? null : Scope.Parse(scope); }
        catch (FormatException) { throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "invalid scope" }); }
    }

    /// <summary>Resolve policy acceptance, replacement or rejection of the requested scope.</summary>
    public static async Task<Scope?> AcceptScopeAsync<TClient, TUser>(ITokenPolicy<TClient, TUser> policy, TClient client, TUser? user, Scope? requested, CancellationToken cancellationToken = default)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(client);
        cancellationToken.ThrowIfCancellationRequested();
        return await policy.AcceptedScopeAsync(client, user, requested, cancellationToken).ConfigureAwait(false) switch
        {
            ScopeDecision.Accept => requested,
            ScopeDecision.Grant grant => grant.Scope,
            _ => throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = requested == null ? "scope required" : "invalid scope" })
        };
    }

    /// <summary>Bound a credential lifetime before signing it. A null expiry represents an unlimited lifetime.</summary>
    public static DateTimeOffset CapAtFamilyExpiry(DateTimeOffset? expiry, DateTimeOffset familyExpiry)
        => expiry is { } end && end < familyExpiry ? end : familyExpiry;

    /// <summary>Generate an unsaved credential after authorizing the subject, resource and scope.
    /// The request ExpiresAt value is the family expiry ceiling for both credentials. Carry the request's verified proof binding in its extensions.</summary>
    public static Task<IssuedToken<TClient, TUser>> GenerateTokenAsync<TClient, TUser>(ITokenPolicy<TClient, TUser> policy,
        ITokenGenerator<TClient, TUser> generator, AccessTokenRequest<TClient, TUser> request, GrantSettings? settings = null, CancellationToken cancellationToken = default)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(generator);
        ArgumentNullException.ThrowIfNull(request);
        settings ??= new();
        ArgumentNullException.ThrowIfNull(settings.Clock);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(settings.MaxAccessTokenBytes);
        cancellationToken.ThrowIfCancellationRequested();
        return AuthorizationServer<TClient, TUser>.GenerateAsync(policy, generator, request, settings.Clock, settings.MaxAccessTokenBytes,
            settings.AllowRefreshToken, null, null, null, cancellationToken);
    }

    /// <summary>Save a new access token or refresh pair in the grant's commit callback.
    /// Code redemption and refresh rotation require their own atomic store operations.</summary>
    public static async Task<IssuedToken<TClient, TUser>> SaveIssuedTokenAsync<TClient, TUser>(ITokenStore<TClient, TUser> store, IssuedToken<TClient, TUser> issued, CancellationToken cancellationToken = default)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(issued);
        cancellationToken.ThrowIfCancellationRequested();
        return issued is IssuedToken<TClient, TUser>.WithRefresh pair ?
            new IssuedToken<TClient, TUser>.WithRefresh(await store.SaveRefreshTokenAsync(pair.Refresh, cancellationToken).ConfigureAwait(false)) :
            new IssuedToken<TClient, TUser>.Access(await store.SaveAsync(issued.Token, cancellationToken).ConfigureAwait(false));
    }
}
