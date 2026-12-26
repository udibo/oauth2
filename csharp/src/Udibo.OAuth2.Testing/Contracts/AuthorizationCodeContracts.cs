namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>A fresh service with registered client and user for authorization code tests.</summary>
/// <param name="Service">Service under test.</param>
/// <param name="Client">Registered test client.</param>
/// <param name="User">Registered test user.</param>
/// <param name="Clock">Clock also used by the service.</param>
/// <param name="OpenHandle">Opens another handle to the same data for each concurrent caller.</param>
/// <example><code>
/// static IEnumerable&lt;ContractCase&gt; Rows(
///     Func&lt;CancellationToken, Task&lt;AuthorizationCodeFixture&lt;IClient, IUser&gt;&gt;&gt; create) =&gt;
///     AuthorizationCodeContracts.Cases(create);
/// </code></example>
public sealed record AuthorizationCodeFixture<TClient, TUser>(IAuthorizationCodeService<TClient, TUser> Service,
    TClient Client, TUser User, TimeProvider Clock, Func<IAuthorizationCodeService<TClient, TUser>> OpenHandle) where TClient : class, IClient where TUser : class, IUser;

/// <summary>Shared rules for authorization code stores.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;AuthorizationCodeFixture&lt;IClient, IUser&gt;&gt;&gt; create) =&gt;
///     AuthorizationCodeContracts.Cases(create);
/// </code></example>
public static class AuthorizationCodeContracts
{
    /// <summary>Creates cases that check code generation, storage and concurrent claims with eight callers.</summary>
    public static IReadOnlyList<ContractCase> Cases<TClient, TUser>(Func<CancellationToken, Task<AuthorizationCodeFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
        => Cases(create, includeDpop: false);

    /// <summary>Includes the thumbprint round trip for stores used with DPoP.</summary>
    public static IReadOnlyList<ContractCase> Cases<TClient, TUser>(Func<CancellationToken, Task<AuthorizationCodeFixture<TClient, TUser>>> create, bool includeDpop)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<AuthorizationCodeFixture<TClient, TUser>, CancellationToken, Task<bool>> check) =>
            new(tag, rule, async ct =>
            {
                var f = await create(ct).ConfigureAwait(false);
                if (!await check(f, ct).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:authorization-code-service/generatecode-returns-unique-strings]",
                "GenerateCode returns unique strings",
                UniqueAsync),
            Case("[contract:authorization-code-service/expiresat-returns-future-date]",
                "ExpiresAt returns a future date",
                async (f,ct)=>await f.Service.ExpiresAtAsync(f.Client,f.User,cancellationToken:ct).ConfigureAwait(false)>f.Clock.GetUtcNow()),
            Case("[contract:authorization-code-service/save-get-round-trips-authorization]",
                "Save + get round-trips an authorization code",
                (f,ct)=>RoundTripAsync(f,ct)),
            Case("[contract:authorization-code-service/preserves-exact-resource-through-save]",
                "Preserves the exact resource through save and get",
                (f,ct)=>RoundTripAsync(f,ct,"https://api.example/path%2Fitem?version=1")),
            .. includeDpop ? new[] { Case("[contract:authorization-code-service/preserves-dpop-jkt-through-save]",
                "A code store used with DPoP preserves the exact dpop_jkt through save and get",
                (f,ct)=>RoundTripAsync(f,ct,dpopJkt:new string('A',43))) } : Array.Empty<ContractCase>(),
            Case("[contract:authorization-code-service/preserves-actor-through-save]",
                "Preserves the RFC 8693 actor through save and get",
                (f,ct)=>RoundTripAsync(f,ct,actor:new ActorClaim("support-7","support-console",new("agent","agent-client")))),
            Case("[contract:authorization-code-service/get-returns-undefined-unknown-code]",
                "Get returns undefined for an unknown code",
                async (f,ct)=>await f.Service.GetAsync("missing",ct).ConfigureAwait(false)==null),
            Case("[contract:authorization-code-service/get-finds-nothing-by-placeholder-code]",
                "Get finds nothing for the placeholder a secret prints, with a code saved",
                async (f,ct)=>{await SaveAsync(f,ct).ConfigureAwait(false);return await f.Service.GetAsync(Secret.Placeholder,ct).ConfigureAwait(false)==null;}),
            Case("[contract:authorization-code-service/revoke-deletes-code-string]",
                "Revoke deletes the code by string",
                (f,ct)=>ClaimAsync(f,1,ct)),
            Case("[contract:authorization-code-service/revoke-returns-false-unknown-code]",
                "Revoke returns false for an unknown code",
                async (f,ct)=>!await f.Service.RevokeAsync("missing",ct).ConfigureAwait(false)),
            Case("[contract:authorization-code-service/revoke-answers-false-code-already]",
                "Revoke answers false for a code it already revoked",
                async (f,ct)=>{
var key=(await SaveAsync(f,ct).ConfigureAwait(false)).Code.Expose();
return await f.Service.RevokeAsync(key,ct).ConfigureAwait(false) && !await f.Service.RevokeAsync(key,ct).ConfigureAwait(false);
}),
            Case("[contract:authorization-code-service/revoke-claims-saved-code-exactly]",
                "Revoke claims a saved code for exactly one of several concurrent callers",
                (f,ct)=>ClaimAsync(f,8,ct))
        ]);
    }

    private static async Task<bool> UniqueAsync<TClient, TUser>(AuthorizationCodeFixture<TClient, TUser> f, CancellationToken ct)
        where TClient : class, IClient where TUser : class, IUser
    {
        var a = await f.Service.GenerateCodeAsync(f.Client, f.User, cancellationToken: ct).ConfigureAwait(false);
        var b = await f.Service.GenerateCodeAsync(f.Client, f.User, cancellationToken: ct).ConfigureAwait(false);
        return a.Expose().Length > 0 && b.Expose().Length > 0 && !a.Matches(b);
    }

    private static async Task<AuthorizationCode<TClient, TUser>> SaveAsync<TClient, TUser>(AuthorizationCodeFixture<TClient, TUser> f,
        CancellationToken ct, string? resource = null, ActorClaim? actor = null, string? dpopJkt = null) where TClient : class, IClient where TUser : class, IUser
    {
        var key = await f.Service.GenerateCodeAsync(f.Client, f.User, cancellationToken: ct).ConfigureAwait(false);
        var expires = await f.Service.ExpiresAtAsync(f.Client, f.User, cancellationToken: ct).ConfigureAwait(false);
        var record = new AuthorizationCode<TClient, TUser>(key, expires, f.Client, f.User)
        {
            RedirectUri = "http://app/cb",
            Challenge = "abc",
            ChallengeMethod = "S256",
            Nonce = "nonce-1",
            Resource = resource,
            DpopJkt = dpopJkt,
            Actor = actor
        };
        var saved = await f.Service.SaveAsync(record, ct).ConfigureAwait(false);
        if (!key.Matches(saved.Code) || saved.DpopJkt != dpopJkt || saved.Resource != resource || saved.Actor != actor)
            throw new InvalidOperationException("Save changed the code or its bindings.");
        return record;
    }

    private static async Task<bool> RoundTripAsync<TClient, TUser>(AuthorizationCodeFixture<TClient, TUser> f,
        CancellationToken ct, string? resource = null, ActorClaim? actor = null, string? dpopJkt = null) where TClient : class, IClient where TUser : class, IUser
    {
        var original = await SaveAsync(f, ct, resource, actor, dpopJkt).ConfigureAwait(false);
        var stored = await f.Service.GetAsync(original.Code.Expose(), ct).ConfigureAwait(false);
        return stored != null && original.Code.Matches(stored.Code) && stored.Client.Id == f.Client.Id && stored.User.Id == f.User.Id &&
            stored.ExpiresAt.ToUnixTimeMilliseconds() == original.ExpiresAt.ToUnixTimeMilliseconds() &&
            stored.RedirectUri == original.RedirectUri && stored.Challenge == original.Challenge &&
            stored.ChallengeMethod == original.ChallengeMethod && stored.Nonce == original.Nonce &&
            stored.DpopJkt == dpopJkt && stored.Resource == resource && stored.Actor == actor;
    }

    private static async Task<bool> ClaimAsync<TClient, TUser>(AuthorizationCodeFixture<TClient, TUser> f, int count, CancellationToken ct)
        where TClient : class, IClient where TUser : class, IUser
    {
        var code = (await SaveAsync(f, ct).ConfigureAwait(false)).Code.Expose();
        int winners = 0, arrived = 0;
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = new ParallelOptions { MaxDegreeOfParallelism = count, CancellationToken = ct };
        await Parallel.ForEachAsync(Enumerable.Range(0, count), options, async (_, token) =>
        {
            var handle = f.OpenHandle();
            if (Interlocked.Increment(ref arrived) == count) start.SetResult();
            await start.Task.WaitAsync(token).ConfigureAwait(false);
            if (await handle.RevokeAsync(code, token).ConfigureAwait(false)) Interlocked.Increment(ref winners);
        }).ConfigureAwait(false);
        return winners == 1 && await f.Service.GetAsync(code, ct).ConfigureAwait(false) == null;
    }
}
