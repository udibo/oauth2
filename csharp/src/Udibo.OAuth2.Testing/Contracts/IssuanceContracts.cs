namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Policy and generator contract inputs.</summary>
/// <param name="Service">Fresh implementation under test.</param>
/// <param name="Client">Registered client.</param>
/// <param name="User">Resource owner.</param>
/// <param name="Scope">Scope supported by the policy.</param>
/// <param name="Clock">Clock used by the implementation.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;IssuanceFixture&lt;ITokenPolicy&lt;IClient, IUser&gt;, IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in IssuanceContracts.Policies(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record IssuanceFixture<TService, TClient, TUser>(TService Service, TClient Client, TUser User, Scope Scope, TimeProvider Clock)
    where TService : class where TClient : class, IClient where TUser : class, IUser;

/// <summary>Shared issuance policy and credential generation contracts.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;IssuanceFixture&lt;ITokenPolicy&lt;IClient, IUser&gt;, IClient, IUser&gt;&gt;&gt; create) =&gt;
///     IssuanceContracts.Policies(create);
/// </code></example>
public static class IssuanceContracts
{
    private static ContractCase Check<T>(string tag, string rule, Func<CancellationToken, Task<T>> create, Func<T, CancellationToken, Task<bool>> check) =>
        new(tag, rule, async ct =>
        {
            var fixture = await create(ct).ConfigureAwait(false);
            if (!await check(fixture, ct).ConfigureAwait(false)) throw new InvalidOperationException(rule);
        });

    private static bool Future(DateTimeOffset? deadline, DateTimeOffset anchor) => deadline == null || deadline.Value.ToUnixTimeMilliseconds() > anchor.ToUnixTimeMilliseconds();

    /// <summary>Checks supported scopes and every expiry hook against the supplied clock.</summary>
    public static IReadOnlyList<ContractCase> Policies<TClient, TUser>(Func<CancellationToken, Task<IssuanceFixture<ITokenPolicy<TClient, TUser>, TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        return Array.AsReadOnly<ContractCase>([
        Check("[contract:token-policy/grants-supported-scope-client-user]","acceptedScope grants a supported scope to a client and user, unchanged",create,async(f,ct)=>{
            var result=await f.Service.AcceptedScopeAsync(f.Client,f.User,f.Scope,ct).ConfigureAwait(false);
            return result is ScopeDecision.Accept || result is ScopeDecision.Grant grant && grant.Scope.ToString()==f.Scope.ToString();
        }),
        Check("[contract:token-policy/accepts-scope-client-no-user]","acceptedScope does not refuse a supported scope for a client with no user",create,
            async(f,ct)=>await f.Service.AcceptedScopeAsync(f.Client,null,f.Scope,ct).ConfigureAwait(false) is ScopeDecision.Accept or ScopeDecision.Grant),
        Check("[contract:token-policy/dates-access-expiry-after-now]","accessTokenExpiresAt is after now, or none, with and without a user",create,async(f,ct)=>{
            var before = f.Clock.GetUtcNow();
            if (!Future(await f.Service.AccessTokenExpiresAtAsync(f.Client, f.User, f.Scope, ct).ConfigureAwait(false), before)) return false;
            var other = await create(ct).ConfigureAwait(false);
            before = other.Clock.GetUtcNow();
            return Future(await other.Service.AccessTokenExpiresAtAsync(other.Client, null, other.Scope, ct).ConfigureAwait(false), before);
        }),
        Check("[contract:token-policy/dates-refresh-expiry-after-now]","refreshTokenExpiresAt is after now, or none",create,async(f,ct)=>{
            var before=f.Clock.GetUtcNow();
            return Future(await f.Service.RefreshTokenExpiresAtAsync(f.Client,f.User,f.Scope,ct).ConfigureAwait(false),before);
        }),
        Check("[contract:token-policy/ends-family-after-anchor]","refreshTokenFamilyExpiresAt is after the family anchor, or none",create,async(f,ct)=>{
            var anchor=f.Clock.GetUtcNow();
            return Future(await f.Service.RefreshTokenFamilyExpiresAtAsync(f.Client,f.User,anchor,f.Scope,ct).ConfigureAwait(false),anchor);
        })]);
    }

    private static bool Valid(Secret secret) => secret.MatchesPresented(secret.Expose());
    private static bool Distinct(Secret first, Secret second) => Valid(first) && Valid(second) && !first.Matches(second);

    /// <summary>Checks fresh credentials with identical requests and issuance without a user.</summary>
    public static IReadOnlyList<ContractCase> Generators<TClient, TUser>(Func<CancellationToken, Task<IssuanceFixture<ITokenGenerator<TClient, TUser>, TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        return Array.AsReadOnly<ContractCase>([
        Check("[contract:token-generator/produces-unique-access-tokens]","generateAccessToken produces a distinct string on every call",create,async(f,ct)=>{
            var request=new AccessTokenRequest<TClient,TUser>(f.Client,f.User);
            return Distinct(await f.Service.GenerateAccessTokenAsync(request,ct).ConfigureAwait(false),await f.Service.GenerateAccessTokenAsync(request,ct).ConfigureAwait(false));
        }),
        Check("[contract:token-generator/produces-unique-refresh-tokens]","generateRefreshToken produces a distinct string on every call",create,async(f,ct)=>{
            var request=new RefreshTokenRequest<TClient,TUser>(f.Client,f.User);
            return Distinct(await f.Service.GenerateRefreshTokenAsync(request,ct).ConfigureAwait(false),await f.Service.GenerateRefreshTokenAsync(request,ct).ConfigureAwait(false));
        }),
        Check("[contract:token-generator/generates-access-token-client-no-user]","generateAccessToken produces a non-empty string for a client with no user",create,
            async(f,ct)=>Valid(await f.Service.GenerateAccessTokenAsync(new(f.Client,null),ct).ConfigureAwait(false)))]);
    }
}
