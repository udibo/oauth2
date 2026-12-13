namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>A fresh test directory containing one named user with the supplied password.</summary>
/// <param name="Service">User directory under test.</param>
/// <param name="User">Registered user with a nonempty Username.</param>
/// <param name="Password">Test password.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;UserFixture&lt;IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in AccountContracts.Users(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record UserFixture<TUser>(IUserService<TUser> Service, TUser User, Secret Password) where TUser : class, IUser;

/// <summary>A fresh directory with a public client without an owner and a confidential client with one.</summary>
/// <param name="Service">Client directory under test.</param>
/// <param name="Public">Public registration.</param>
/// <param name="Confidential">Confidential registration.</param>
/// <param name="Credential">Confidential client secret.</param>
/// <param name="Owner">Account associated with the confidential client.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;ClientFixture&lt;IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in AccountContracts.Clients(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record ClientFixture<TClient, TUser>(IClientService<TClient, TUser> Service, TClient Public, TClient Confidential,
    Secret Credential, TUser Owner) where TClient : class, IClient where TUser : class, IUser;

/// <summary>Framework-neutral shared tests for application account services.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;UserFixture&lt;IUser&gt;&gt;&gt; create) =&gt;
///     AccountContracts.Users(create);
/// </code></example>
public static class AccountContracts
{
    private static string Wrong(Secret correct) => correct.Expose().StartsWith('X') ? "Y-invalid" : "X-invalid";

    /// <summary>Checks lookups and authentication against a fresh user fixture for each rule.</summary>
    public static IReadOnlyList<ContractCase> Users<TUser>(Func<CancellationToken, Task<UserFixture<TUser>>> create)
        where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<UserFixture<TUser>, CancellationToken, Task<bool>> check) =>
            new(tag, rule, async ct =>
            {
                var f = await create(ct).ConfigureAwait(false);
                ArgumentException.ThrowIfNullOrEmpty(f.User.Username);
                if (!await check(f, ct).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:user-service/get/returns-undefined-unknown-id]",
                "get: returns undefined for an unknown id",
                async (f,ct)=>await f.Service.GetAsync(f.User.Id+"-absent",ct).ConfigureAwait(false) == null),
            Case("[contract:user-service/get/returns-user-known-id]",
                "get: returns the user for a known id",
                async (f,ct)=>SameUser(await f.Service.GetAsync(f.User.Id,ct).ConfigureAwait(false),f.User)),
            Case("[contract:user-service/getauthenticated/returns-undefined-unknown-username]",
                "getAuthenticated: returns undefined for an unknown username",
                async (f,ct)=>await f.Service.GetAuthenticatedAsync(f.User.Username+"-absent",f.Password.Expose(),ct).ConfigureAwait(false) == null),
            Case("[contract:user-service/getauthenticated/returns-undefined-wrong-password]",
                "getAuthenticated: returns undefined for a wrong password",
                async (f,ct)=>await f.Service.GetAuthenticatedAsync(f.User.Username!,Wrong(f.Password),ct).ConfigureAwait(false) == null),
            Case("[contract:user-service/getauthenticated/returns-user-username-password-match]",
                "getAuthenticated: returns the user when username + password match",
                async (f,ct)=>SameUser(await f.Service.GetAuthenticatedAsync(f.User.Username!,f.Password.Expose(),ct).ConfigureAwait(false),f.User))
        ]);
    }

    private static bool SameUser(IUser? found, IUser expected) => found != null && found.Id == expected.Id && found.Username == expected.Username;

    /// <summary>Checks public and confidential authentication, lookups and owner resolution.</summary>
    public static IReadOnlyList<ContractCase> Clients<TClient, TUser>(Func<CancellationToken, Task<ClientFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<ClientFixture<TClient, TUser>, CancellationToken, Task<bool>> check) =>
            new(tag, rule, async ct =>
            {
                var f = await create(ct).ConfigureAwait(false);
                if (!await check(f, ct).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:client-service/get/returns-undefined-unknown-id]",
                "get: returns undefined for an unknown id",
                async (f,ct)=>await f.Service.GetAsync(f.Public.Id+"-absent",ct).ConfigureAwait(false) == null),
            Case("[contract:client-service/get/returns-registered-client]",
                "get: returns the registered client",
                async (f,ct)=>(await f.Service.GetAsync(f.Confidential.Id,ct).ConfigureAwait(false))?.Id == f.Confidential.Id),
            Case("[contract:client-service/getauthenticated/returns-public-client-without-secret]",
                "getAuthenticated: returns the public client without a secret",
                async (f,ct)=>(await f.Service.GetAuthenticatedAsync(f.Public.Id,null,ct).ConfigureAwait(false))?.Id == f.Public.Id),
            Case("[contract:client-service/getauthenticated/returns-undefined-public-client-presents]",
                "getAuthenticated: returns undefined for a public client that presents a secret",
                async (f,ct)=>await f.Service.GetAuthenticatedAsync(f.Public.Id,f.Credential.Expose(),ct).ConfigureAwait(false) == null),
            Case("[contract:client-service/getauthenticated/returns-public-client-presented-secret]",
                "getAuthenticated: returns the public client when the presented secret is empty",
                async (f,ct)=>(await f.Service.GetAuthenticatedAsync(f.Public.Id,"",ct).ConfigureAwait(false))?.Id == f.Public.Id),
            Case("[contract:client-service/getauthenticated/returns-undefined-confidential-client-no]",
                "getAuthenticated: returns undefined for a confidential client when no secret is supplied",
                async (f,ct)=>await f.Service.GetAuthenticatedAsync(f.Confidential.Id,null,ct).ConfigureAwait(false) == null),
            Case("[contract:client-service/getauthenticated/returns-undefined-confidential-client-wrong]",
                "getAuthenticated: returns undefined for a confidential client with a wrong secret",
                async (f,ct)=>await f.Service.GetAuthenticatedAsync(f.Confidential.Id,Wrong(f.Credential),ct).ConfigureAwait(false) == null),
            Case("[contract:client-service/getauthenticated/returns-undefined-placeholder-secret]",
                "getAuthenticated: returns undefined for a confidential client presented the placeholder a secret prints",
                async (f,ct)=>await f.Service.GetAuthenticatedAsync(f.Confidential.Id,Secret.Placeholder,ct).ConfigureAwait(false) == null),
            Case("[contract:client-service/getauthenticated/returns-confidential-client-matching-secret]",
                "getAuthenticated: returns the confidential client with a matching secret",
                async (f,ct)=>(await f.Service.GetAuthenticatedAsync(f.Confidential.Id,f.Credential.Expose(),ct).ConfigureAwait(false))?.Id == f.Confidential.Id),
            Case("[contract:client-service/getuser/resolves-nothing-client-registered-without]",
                "getUser: resolves nothing for a client registered without a user, rather than failing",
                async (f,ct)=>await f.Service.GetUserAsync(f.Public,ct).ConfigureAwait(false) == null),
            Case("[contract:client-service/getuser/returns-associated-user-was-registered]",
                "getUser: returns the associated user when one was registered",
                async (f,ct)=>(await f.Service.GetUserAsync(f.Confidential,ct).ConfigureAwait(false))?.Id == f.Owner.Id)
        ]);
    }

}
