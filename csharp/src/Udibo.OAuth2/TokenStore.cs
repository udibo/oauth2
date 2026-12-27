using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Access token and the authorization it represents.</summary>
/// <example><code>
/// static bool Expired(Token&lt;IClient, IUser&gt; token, TimeProvider clock) =&gt;
///     Expiry.IsExpired(clock, token.AccessTokenExpiresAt);
/// </code></example>
public sealed class Token<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Checks the client and optional user identifiers. Digest-only stores may leave the access secret empty on a refresh lookup.</summary>
    public Token(Secret accessToken, TClient client, TUser? user = null)
    {
        ArgumentNullException.ThrowIfNull(accessToken);
        _ = Subjects.Resolve(client, user);
        AccessToken = accessToken;
        Client = client;
        User = user;
    }
    /// <summary>Access credential. An empty value cannot authenticate or be saved.</summary>
    public Secret AccessToken { get; }
    /// <summary>First invalid instant, if time limited.</summary>
    public DateTimeOffset? AccessTokenExpiresAt { get; init; }
    /// <summary>Client that received the token.</summary>
    public TClient Client { get; }
    /// <summary>Resource owner, absent for a client acting on its own behalf.</summary>
    public TUser? User { get; }
    /// <summary>Exact resource inherited from the grant.</summary>
    public string? Resource { get; init; }
    /// <summary>Authorized scopes, if specified.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Snapshot of verified JWT or introspection claims. Each read returns an independent copy.</summary>
    public JsonObject? Claims { get => field?.DeepClone().AsObject(); init => field = value?.DeepClone().AsObject(); }
    /// <summary>Authorization code for indexing tokens issued by the same exchange.</summary>
    public Secret? Code { get; init; }
    /// <summary>Lowercase hexadecimal SHA-256 of the PKCE verifier used during exchange.</summary>
    public string? CodeVerifierHash { get; init; }
    /// <summary>Transient OIDC nonce. Never persist this field.</summary>
    public string? Nonce { get; init; }
    /// <summary>Original authentication event, retained through refreshes.</summary>
    public AuthenticationContext? AuthenticationContext { get; init; }
    /// <summary>Delegation chain, retained on every read.</summary>
    public ActorClaim? Actor { get; init; }
    /// <summary>Lowercase hexadecimal SHA-256 of the parent credential. Revocation cascades to descendants.</summary>
    public string? ExchangedFrom { get; init; }
    /// <summary>Key required for proof of possession, retained on every read.</summary>
    public TokenConfirmation? Confirmation { get; init; }
}

/// <summary>An access token with its refresh credential and rotation history.</summary>
/// <example><code>
/// static Task&lt;RefreshToken&lt;IClient, IUser&gt;?&gt; FindAsync(ITokenStore&lt;IClient, IUser&gt; store, Secret refresh) =&gt;
///     store.GetRefreshTokenAsync(refresh.Expose());
/// </code></example>
public sealed class RefreshToken<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Pairs an access record with its refresh credential.</summary>
    public RefreshToken(Token<TClient, TUser> token, Secret credential)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(credential);
        if (credential.Expose().Length == 0) throw new ArgumentException("Refresh credential cannot be empty.", nameof(credential));
        Token = token;
        Credential = credential;
    }
    /// <summary>Associated access record.</summary>
    public Token<TClient, TUser> Token { get; }
    /// <summary>Refresh credential.</summary>
    public Secret Credential { get; }
    /// <summary>First invalid instant of the refresh credential.</summary>
    public DateTimeOffset? RefreshTokenExpiresAt { get; init; }
    /// <summary>Stable identifier shared by every generation.</summary>
    public string? FamilyId { get; init; }
    /// <summary>Original issuance instant used to cap the family lifetime.</summary>
    public DateTimeOffset? FamilyCreatedAt { get; init; }
    /// <summary>Original refresh permissions. When absent, use the accompanying access scope.</summary>
    public Scope? RefreshScope { get; init; }
    /// <summary>Instant this credential rotated out. Absent on live tokens and explicit revocations.</summary>
    public DateTimeOffset? RotatedAt { get; init; }
}

/// <summary>Reads the access record for an unauthenticated presentation.</summary>
/// <example><code>
/// static Task&lt;Token&lt;IClient, IUser&gt;?&gt; FindAsync(ITokenReader&lt;IClient, IUser&gt; reader, Secret token) =&gt;
///     reader.GetTokenAsync(token.Expose());
/// </code></example>
public interface ITokenReader<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Returns null for unknown or revoked tokens. Callers check expiry and binding.</summary>
    Task<Token<TClient, TUser>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default);
}

/// <summary>Stores credential digests and stable account identifiers. Preserve bindings and original authentication evidence. Never persist the transient nonce.</summary>
/// <example><code>
/// static Task&lt;RefreshToken&lt;IClient, IUser&gt;?&gt; FindAsync(ITokenStore&lt;IClient, IUser&gt; store, Secret refresh) =&gt;
///     store.GetRefreshTokenAsync(refresh.Expose());
/// </code></example>
public interface ITokenStore<TClient, TUser> : ITokenReader<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Finds a refresh credential that has not been revoked or rotated out.</summary>
    Task<RefreshToken<TClient, TUser>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default);
    /// <summary>Persists an access record and its replay indexes.</summary>
    Task<Token<TClient, TUser>> SaveAsync(Token<TClient, TUser> token, CancellationToken cancellationToken = default);
    /// <summary>Persists both credentials in one operation. A late write to a revoked family must be stored already revoked.</summary>
    Task<RefreshToken<TClient, TUser>> SaveRefreshTokenAsync(RefreshToken<TClient, TUser> token, CancellationToken cancellationToken = default);
    /// <summary>Revokes a credential and its dependents. Reports whether any live token was removed. After losing a rotation race, return false only once the tombstone is visible.</summary>
    Task<bool> RevokeAsync(string value, TokenTypeHint tokenType, CancellationToken cancellationToken = default);
    /// <summary>Looks up a tombstone for replay detection.</summary>
    Task<RefreshToken<TClient, TUser>?> GetRevokedRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default);
    /// <summary>Revokes all generations and keeps later writes to this family revoked.</summary>
    Task<bool> RevokeFamilyAsync(string familyId, CancellationToken cancellationToken = default);
    /// <summary>Revokes every token and family issued for the given user.</summary>
    Task<bool> RevokeByUserAsync(string userId, CancellationToken cancellationToken = default);
}

/// <summary>Required persistence operations for refresh grants.</summary>
/// <example><code>
/// static Task&lt;bool&gt; ActiveAsync(IRefreshTokenStore&lt;IClient, IUser&gt; store, string family) =&gt;
///     store.HasLiveRefreshTokenAsync(family);
/// </code></example>
public interface IRefreshTokenStore<TClient, TUser> : ITokenStore<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Atomically replaces a live credential and makes its tombstone visible at claim time. Use the injected clock for the rotation instant. Refuse rotation if either family is revoked. Return null for a lost claim. Roll back the claim if saving fails.</summary>
    Task<RefreshToken<TClient, TUser>?> RotateAsync(RefreshToken<TClient, TUser> current, RefreshToken<TClient, TUser> successor, CancellationToken cancellationToken = default);
    /// <summary>Checks for an unexpired, unrevoked refresh credential using the injected clock.</summary>
    Task<bool> HasLiveRefreshTokenAsync(string familyId, CancellationToken cancellationToken = default);
    /// <summary>Compare the injected clock against the persisted rotation instant, ignoring any timestamp supplied by the caller.</summary>
    Task<bool> IsWithinReplayGraceAsync(RefreshToken<TClient, TUser> tombstone, TimeSpan grace, CancellationToken cancellationToken = default);
}

#pragma warning disable CA1034 // Qualify the closed set of result cases with their parent type.
/// <summary>One issuance, either an access credential alone or a pair saved together.</summary>
/// <example><code>
/// static Token&lt;IClient, IUser&gt; Access(IssuedToken&lt;IClient, IUser&gt; issued) =&gt; issued.Token;
/// </code></example>
public abstract record IssuedToken<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    // A record's protected copy constructor can bypass a private constructor.
    // Only types in this assembly can implement this abstract member.
    private protected abstract string CaseName { get; }
    /// <summary>Returns the case name without credential, scope or error details.</summary>
    public sealed override string ToString() => CaseName;

    private IssuedToken(Token<TClient, TUser> token)
    {
        ArgumentNullException.ThrowIfNull(token);
        Token = token;
    }
    /// <summary>Access record common to both cases.</summary>
    public Token<TClient, TUser> Token { get; }
    /// <summary>Access-only issuance.</summary>
    /// <example><code>
    /// static bool IsAccess(IssuedToken&lt;IClient, IUser&gt; result) =&gt; result is IssuedToken&lt;IClient, IUser&gt;.Access;
    /// </code></example>
    public sealed record Access : IssuedToken<TClient, TUser>
    {
        private protected override string CaseName => nameof(Access);
        /// <summary>Wraps the access record.</summary>
        public Access(Token<TClient, TUser> token) : base(token) { }
    }
    /// <summary>Access and refresh credentials issued together.</summary>
    /// <example><code>
    /// static bool IsWithRefresh(IssuedToken&lt;IClient, IUser&gt; result) =&gt; result is IssuedToken&lt;IClient, IUser&gt;.WithRefresh;
    /// </code></example>
    public sealed record WithRefresh : IssuedToken<TClient, TUser>
    {
        private protected override string CaseName => nameof(WithRefresh);
        /// <summary>Wraps the pair without duplicating the access record.</summary>
        public WithRefresh(RefreshToken<TClient, TUser> refresh) : base((refresh ?? throw new ArgumentNullException(nameof(refresh))).Token) => Refresh = refresh;
        /// <summary>Refresh record including its access token.</summary>
        public RefreshToken<TClient, TUser> Refresh { get; }
    }
}

/// <summary>Result of atomically claiming a presented code and saving the issuance. Unexpected failures propagate for retry.</summary>
/// <example><code>
/// static bool Committed(CodeExchangeOutcome&lt;IClient, IUser&gt; result) =&gt;
///     result is CodeExchangeOutcome&lt;IClient, IUser&gt;.Exchanged;
/// </code></example>
public abstract record CodeExchangeOutcome<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    // A record's protected copy constructor can bypass a private constructor.
    // Only types in this assembly can implement this abstract member.
    private protected abstract string CaseName { get; }
    /// <summary>Returns the case name without credential, scope or error details.</summary>
    public sealed override string ToString() => CaseName;

    private CodeExchangeOutcome() { }
    /// <summary>The store committed both operations.</summary>
    /// <example><code>
    /// static bool IsExchanged(CodeExchangeOutcome&lt;IClient, IUser&gt; result) =&gt; result is CodeExchangeOutcome&lt;IClient, IUser&gt;.Exchanged;
    /// </code></example>
    public sealed record Exchanged : CodeExchangeOutcome<TClient, TUser>
    {
        private protected override string CaseName => nameof(Exchanged);
        /// <summary>Records the committed issuance.</summary>
        public Exchanged(IssuedToken<TClient, TUser> token) => Token = token ?? throw new ArgumentNullException(nameof(token));
        /// <summary>Committed issuance.</summary>
        public IssuedToken<TClient, TUser> Token { get; }
    }
    /// <summary>Another caller claimed this code or it was absent. Nothing was saved.</summary>
    /// <example><code>
    /// static bool IsClaimed(CodeExchangeOutcome&lt;IClient, IUser&gt; result) =&gt; result is CodeExchangeOutcome&lt;IClient, IUser&gt;.Claimed;
    /// </code></example>
    public sealed record Claimed : CodeExchangeOutcome<TClient, TUser>
    {
        private protected override string CaseName => nameof(Claimed);
    }
    /// <summary>Nothing was saved. Only a client error spends the code at the grant boundary.</summary>
    /// <example><code>
    /// static bool IsRefused(CodeExchangeOutcome&lt;IClient, IUser&gt; result) =&gt; result is CodeExchangeOutcome&lt;IClient, IUser&gt;.Refused;
    /// </code></example>
    public sealed record Refused : CodeExchangeOutcome<TClient, TUser>
    {
        private protected override string CaseName => nameof(Refused);
        /// <summary>Preserves the exact protocol error for classification.</summary>
        public Refused(OAuth2Exception error) => Error = error ?? throw new ArgumentNullException(nameof(error));
        /// <summary>Store refusal, classified by its own HTTP status.</summary>
        public OAuth2Exception Error { get; }
    }
}
#pragma warning restore CA1034

/// <summary>Atomic persistence required for authorization code grants.</summary>
/// <example><code>
/// static Task&lt;CodeExchangeOutcome&lt;IClient, IUser&gt;&gt; CommitAsync(
///     IAuthorizationCodeTokenStore&lt;IClient, IUser&gt; store, Secret code,
///     AuthorizationCode&lt;IClient, IUser&gt; record, IssuedToken&lt;IClient, IUser&gt; issued) =&gt;
///     store.ExchangeCodeAsync(code.Expose(), record, issued);
/// </code></example>
public interface IAuthorizationCodeTokenStore<TClient, TUser> : ITokenStore<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Claim and index by the presented code. Commit the claim and issuance together or neither.</summary>
    Task<CodeExchangeOutcome<TClient, TUser>> ExchangeCodeAsync(string code, AuthorizationCode<TClient, TUser> authorizationCode, IssuedToken<TClient, TUser> token, CancellationToken cancellationToken = default);
    /// <summary>Revokes associated tokens and families only when each supplied client ID and verifier hash matches. A missing stored hash fails a supplied hash check.</summary>
    Task<bool> RevokeCodeAsync(string code, TClient? client, string? codeVerifierHash, CancellationToken cancellationToken = default);
}

/// <summary>Atomic persistence required for device code grants.</summary>
/// <example><code>
/// static Task&lt;CodeExchangeOutcome&lt;IClient, IUser&gt;&gt; CommitAsync(
///     IDeviceCodeTokenStore&lt;IClient, IUser&gt; store, Secret code,
///     DeviceAuthorization&lt;IClient, IUser&gt; record, IssuedToken&lt;IClient, IUser&gt; issued) =&gt;
///     store.ExchangeDeviceCodeAsync(code.Expose(), record, issued);
/// </code></example>
public interface IDeviceCodeTokenStore<TClient, TUser> : ITokenStore<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Claims the presented device code and saves the issuance together or neither.</summary>
    Task<CodeExchangeOutcome<TClient, TUser>> ExchangeDeviceCodeAsync(string deviceCode, DeviceAuthorization<TClient, TUser> authorization, IssuedToken<TClient, TUser> token, CancellationToken cancellationToken = default);
}
