using System.Diagnostics.CodeAnalysis;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>One worker's view of the authorization records and the atomic token store.</summary>
/// <param name="Service">Code or device authorization service.</param>
/// <param name="Store">Store that claims records from this service.</param>
/// <param name="Close">Releases resources when the worker closes.</param>
/// <example><code>
/// static async Task CloseAsync(ExchangeHandle&lt;IAuthorizationCodeService&lt;IClient, IUser&gt;, IAuthorizationCodeTokenStore&lt;IClient, IUser&gt;&gt; handle) =&gt;
///     await handle.DisposeAsync();
/// </code></example>
public sealed record ExchangeHandle<TService, TStore>(TService Service, TStore Store, Func<ValueTask>? Close = null) : IAsyncDisposable
    where TService : class where TStore : class
{
    /// <inheritdoc/>
    public ValueTask DisposeAsync() => Close?.Invoke() ?? ValueTask.CompletedTask;
}

/// <summary>Isolated exchange state shared by all handles within one test.</summary>
/// <param name="Primary">Primary service and token store.</param>
/// <param name="OpenHandle">Opens another worker over the same committed state.</param>
/// <param name="Client">Registered client.</param>
/// <param name="User">Approving user.</param>
/// <param name="Clock">Injected clock.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;ExchangeFixture&lt;IClient, IUser, IAuthorizationCodeService&lt;IClient, IUser&gt;, IAuthorizationCodeTokenStore&lt;IClient, IUser&gt;&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in ExchangeContracts.Codes(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record ExchangeFixture<TClient, TUser, TService, TStore>(ExchangeHandle<TService, TStore> Primary,
    Func<CancellationToken, Task<ExchangeHandle<TService, TStore>>> OpenHandle, TClient Client, TUser User, TimeProvider Clock)
    where TClient : class, IClient where TUser : class, IUser where TService : class where TStore : class, ITokenStore<TClient, TUser>;

/// <summary>Code exchange contracts for stores with no asynchronous gap between claim and insert.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;ExchangeFixture&lt;IClient, IUser, IAuthorizationCodeService&lt;IClient, IUser&gt;, IAuthorizationCodeTokenStore&lt;IClient, IUser&gt;&gt;&gt;&gt; create) =&gt;
///     ExchangeContracts.Codes(create);
/// </code></example>
public static class ExchangeContracts
{
    /// <summary>Checks claims, replay indexes and multi-worker exchanges for authorization codes.</summary>
    public static IReadOnlyList<ContractCase> Codes<TClient, TUser>(Func<CancellationToken, Task<ExchangeFixture<TClient, TUser, IAuthorizationCodeService<TClient, TUser>, IAuthorizationCodeTokenStore<TClient, TUser>>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<CodeScenario<TClient, TUser>, Task> run) => new(tag, rule, async ct =>
        {
            var fixture = await create(ct).ConfigureAwait(false);
            await using (fixture.Primary.ConfigureAwait(false)) await run(new(fixture, ct)).ConfigureAwait(false);
        });
        return Array.AsReadOnly<ContractCase>([
            new ContractCase("[contract:code-exchange/revokecode-ignores-presented-verifier-replay]",
                "RevokeCode ignores the presented verifier — a replay that names a public client, with any verifier, revokes the token exchangeCode saved (revokeCodeChecksVerifier: false)",
                "C# stores bind a replayed code to the verifier that redeemed it."),
            new ContractCase("[contract:code-exchange/independent-handles-not-covered]",
                "Not run across independent handles: a code's survival and single redemption across workers is not covered (no openHandle)",
                "The C# kit opens independent handles and verifies the committed state after disposal."),
            Case("[contract:code-exchange/claims-code-saves-token-call]",
                "Claims the code and saves its token in one call, findable by the code",
                s=>s.ReplayAsync(false,false)),
            Case("[contract:code-exchange/keeps-codes-resource-token-saves]",
                "Keeps the code's resource on the token it saves",
                s=>s.WorkersAsync(1,false)),
            Case("[contract:code-exchange/revokes-token-saved-codeverifierhash-was]",
                "Revokes the token it saved for the codeVerifierHash it was saved with",
                s=>s.ReplayAsync(true,false)),
            Case("[contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode]",
                "Keeps the token's codeVerifierHash, so revokeCode refuses another verifier and revokes for its own",
                s=>s.ReplayAsync(true,true)),
            Case("[contract:code-exchange/refuses-code-was-already-claimed]",
                "Refuses a code that was already claimed or never stored, persisting nothing",
                s=>s.RepeatAsync()),
            Case("[contract:code-exchange/keys-claim-saved-token-presented]",
                "Keys the claim and the saved token on the presented code, not the record's",
                s=>s.PresentedAsync()),
            Case("[contract:code-exchange/gives-concurrent-exchanges-code-exactly]",
                "Gives concurrent exchanges of one code exactly one token",
                s=>s.WorkersAsync(8,false)),
            Case("[contract:code-exchange/leaves-code-claimable-persists-nothing]",
                "Leaves the code claimable and persists nothing when the token cannot be persisted",
                s=>s.ConflictAsync()),
            Case("[contract:code-exchange/independent-handles/exchanges-code-after-writer-closes]",
                "independent handles: exchanges a code saved through one handle after that handle closes",
                s=>s.WorkersAsync(1,true)),
            Case("[contract:code-exchange/independent-handles/hands-code-exactly-n-handles]",
                "independent handles: hands a code to exactly one of 8 independent handles exchanging it at once",
                s=>s.WorkersAsync(8,true))
        ]);
    }

    /// <summary>Checks device claims and both lookup namespaces through independent workers.</summary>
    public static IReadOnlyList<ContractCase> Devices<TClient, TUser>(Func<CancellationToken, Task<ExchangeFixture<TClient, TUser, IDeviceAuthorizationService<TClient, TUser>, IDeviceCodeTokenStore<TClient, TUser>>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<DeviceScenario<TClient, TUser>, Task> run) => new(tag, rule, async ct =>
        {
            var fixture = await create(ct).ConfigureAwait(false);
            await using (fixture.Primary.ConfigureAwait(false)) await run(new(fixture, ct)).ConfigureAwait(false);
        });
        return Array.AsReadOnly<ContractCase>([
            new ContractCase("[contract:device-code-exchange/independent-handles-not-covered]",
                "Not run across independent handles: an authorization's survival and single redemption across workers is not covered (no openHandle)",
                "The C# kit opens independent handles and verifies the committed state after disposal."),
            Case("[contract:device-code-exchange/claims-authorization-both-codes-saves]",
                "Claims the authorization by both codes and saves its token in one call",
                s=>s.WorkersAsync(1,false)),
            Case("[contract:device-code-exchange/refuses-authorization-was-already-claimed]",
                "Refuses an authorization that was already claimed, persisting nothing",
                s=>s.RepeatAsync()),
            Case("[contract:device-code-exchange/keys-claim-presented-device-code]",
                "Keys the claim on the presented device code, not the record's",
                s=>s.PresentedAsync()),
            Case("[contract:device-code-exchange/persists-exactly-token-n-concurrent]",
                "Persists exactly one token for several concurrent exchanges of one device code",
                s=>s.WorkersAsync(8,false)),
            Case("[contract:device-code-exchange/leaves-authorization-claimable-persists-nothing]",
                "Leaves the authorization claimable and persists nothing when the token cannot be persisted",
                s=>s.ConflictAsync()),
            Case("[contract:device-code-exchange/independent-handles/exchanges-authorization-after-writer-closes]",
                "independent handles: exchanges an authorization approved through one handle after that handle closes",
                s=>s.WorkersAsync(1,true)),
            Case("[contract:device-code-exchange/independent-handles/hands-authorization-exactly-n-handles]",
                "independent handles: hands an authorization to exactly one of 8 independent handles exchanging it at once",
                s=>s.WorkersAsync(8,true))
        ]);
    }

    /// <summary>Verify concurrent claims and rollback using an instrumented transaction on the primary handle.</summary>
    public static IReadOnlyList<ContractCase> HeldCodes<TClient, TUser>(Func<ClaimBarrier, CancellationToken, Task<ExchangeFixture<TClient, TUser, IAuthorizationCodeService<TClient, TUser>, IAuthorizationCodeTokenStore<TClient, TUser>>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<CodeScenario<TClient, TUser>, ClaimBarrier, Task> run) => new(tag, rule, async ct =>
        {
            var barrier = new ClaimBarrier();
            var fixture = await create(barrier, ct).ConfigureAwait(false);
            await using (fixture.Primary.ConfigureAwait(false)) await run(new(fixture, ct), barrier).ConfigureAwait(false);
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:code-exchange/refuses-second-exchange-starts-first]",
                "Refuses a second exchange that starts while the first is held after its claim",
                (s,b)=>s.HeldAsync(b,false)),
            Case("[contract:code-exchange/does-not-hold-exchange-another]",
                "Does not hold an exchange of another code behind a held one",
                (s,b)=>s.HeldAsync(b,true)),
            Case("[contract:code-exchange/rolls-claim-back-insert-fails]",
                "Rolls the claim back when the insert fails after it",
                (s,b)=>s.RollbackAsync(b)),
        ]);
    }

    /// <summary>Verify concurrent claims and rollback using an instrumented transaction on the primary handle.</summary>
    public static IReadOnlyList<ContractCase> HeldDevices<TClient, TUser>(Func<ClaimBarrier, CancellationToken, Task<ExchangeFixture<TClient, TUser, IDeviceAuthorizationService<TClient, TUser>, IDeviceCodeTokenStore<TClient, TUser>>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<DeviceScenario<TClient, TUser>, ClaimBarrier, Task> run) => new(tag, rule, async ct =>
        {
            var barrier = new ClaimBarrier();
            var fixture = await create(barrier, ct).ConfigureAwait(false);
            await using (fixture.Primary.ConfigureAwait(false)) await run(new(fixture, ct), barrier).ConfigureAwait(false);
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:device-code-exchange/refuses-second-exchange-starts-first]",
                "Refuses a second exchange that starts while the first is held after its claim",
                (s,b)=>s.HeldAsync(b,false)),
            Case("[contract:device-code-exchange/rolls-claim-back-insert-fails]",
                "Rolls the claim back when the insert fails after it",
                (s,b)=>s.RollbackAsync(b)),
        ]);
    }

    private static void Check([DoesNotReturnIf(false)] bool condition)
    {
        if (!condition) throw new InvalidOperationException("Exchange contract failed.");
    }
    private static Secret NewSecret() => new(Guid.NewGuid().ToString("N"));

    private sealed record Grant<TRecord>(Secret Key, TRecord Record, Secret? UserCode = null);

    private abstract class Scenario<TClient, TUser, TService, TStore, TRecord>(ExchangeFixture<TClient, TUser, TService, TStore> fixture, CancellationToken cancellationToken)
        where TClient : class, IClient where TUser : class, IUser where TService : class where TStore : class, ITokenStore<TClient, TUser>
    {
        protected ExchangeFixture<TClient, TUser, TService, TStore> Fixture => fixture;
        protected CancellationToken Ct => cancellationToken;
        protected TStore Store => fixture.Primary.Store;
        protected abstract Task<Grant<TRecord>> SaveAsync(TService service);
        protected abstract Task<bool> RevokeAsync(Grant<TRecord> grant);
        protected abstract Grant<TRecord> Unknown();
        protected abstract Task ClaimableAsync(Grant<TRecord> grant, bool expected);
        protected abstract Task<CodeExchangeOutcome<TClient, TUser>> ExchangeAsync(TStore store, Secret presented, TRecord record, IssuedToken<TClient, TUser> issuance);
        protected abstract Token<TClient, TUser> TokenFor(Grant<TRecord> grant, Secret? credential = null);
        protected virtual Task CheckIndexAsync(Grant<TRecord> presented, Grant<TRecord> other, Token<TClient, TUser> token) => Task.CompletedTask;
        protected async Task LiveAsync(Token<TClient, TUser> token, bool expected)
        {
            var read = await Store.GetTokenAsync(token.AccessToken.Expose(), Ct).ConfigureAwait(false);
            Check((read != null) == expected);
            if (read != null) Check(read.AccessToken.Matches(token.AccessToken) && read.Client.Id == token.Client.Id && read.User?.Id == token.User?.Id && read.Resource == token.Resource);
        }
        protected async Task<bool> AttemptAsync(TStore store, Secret presented, TRecord record, Token<TClient, TUser> token)
        {
            var result = await ExchangeAsync(store, presented, record, new IssuedToken<TClient, TUser>.Access(token)).ConfigureAwait(false);
            if (result is CodeExchangeOutcome<TClient, TUser>.Claimed) return false;
            Check(result is CodeExchangeOutcome<TClient, TUser>.Exchanged saved && saved.Token is IssuedToken<TClient, TUser>.Access && saved.Token.Token.AccessToken.Matches(token.AccessToken) && saved.Token.Token.Resource == token.Resource);
            return true;
        }
        internal async Task HeldAsync(ClaimBarrier barrier, bool unrelated)
        {
            var grant = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var other = unrelated ? await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false) : grant;
            var first = TokenFor(grant);
            var second = TokenFor(other);
            var results = await barrier.RaceAsync(
                () => AttemptAsync(Store, grant.Key, grant.Record, first),
                () => AttemptAsync(Store, other.Key, other.Record, second), unrelated, Ct).ConfigureAwait(false);
            Check(results[0] && results[1] == unrelated);
            await LiveAsync(first, true).ConfigureAwait(false);
            await LiveAsync(second, unrelated).ConfigureAwait(false);
            await ClaimableAsync(grant, false).ConfigureAwait(false);
        }

        internal async Task RollbackAsync(ClaimBarrier barrier)
        {
            var grant = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var token = TokenFor(grant);
            await barrier.RollbackAsync(() => ExchangeAsync(Store, grant.Key, grant.Record, new IssuedToken<TClient, TUser>.Access(token)), Ct).ConfigureAwait(false);
            await ClaimableAsync(grant, true).ConfigureAwait(false);
            await LiveAsync(token, false).ConfigureAwait(false);
            token = TokenFor(grant);
            Check(await AttemptAsync(Store, grant.Key, grant.Record, token).ConfigureAwait(false));
            await LiveAsync(token, true).ConfigureAwait(false);
        }

        internal async Task RepeatAsync()
        {
            var grant = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var first = TokenFor(grant);
            Check(await AttemptAsync(Store, grant.Key, grant.Record, first).ConfigureAwait(false));
            var revoked = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            Check(await RevokeAsync(revoked).ConfigureAwait(false));
            foreach (var attempt in new[] { grant, revoked, Unknown() })
            {
                var next = TokenFor(attempt);
                Check(!await AttemptAsync(Store, attempt.Key, attempt.Record, next).ConfigureAwait(false));
                await LiveAsync(next, false).ConfigureAwait(false);
            }
            await LiveAsync(first, true).ConfigureAwait(false);
            await ClaimableAsync(grant, false).ConfigureAwait(false);
            Check(!await RevokeAsync(grant).ConfigureAwait(false));
        }
        internal async Task PresentedAsync()
        {
            var presented = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var other = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var token = TokenFor(other);
            Check(await AttemptAsync(Store, presented.Key, other.Record, token).ConfigureAwait(false));
            await ClaimableAsync(presented, false).ConfigureAwait(false);
            await ClaimableAsync(other, true).ConfigureAwait(false);
            await LiveAsync(token, true).ConfigureAwait(false);
            await CheckIndexAsync(presented, other, token).ConfigureAwait(false);
        }
        internal async Task WorkersAsync(int count, bool independent)
        {
            Grant<TRecord> grant;
            if (independent)
            {
                var writer = await Fixture.OpenHandle(Ct).ConfigureAwait(false);
                await using (writer.ConfigureAwait(false))
                {
                    Check(!ReferenceEquals(writer.Service, Fixture.Primary.Service));
                    grant = await SaveAsync(writer.Service).ConfigureAwait(false);
                }
            }
            else grant = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            await ClaimableAsync(grant, true).ConfigureAwait(false);
            var handles = new List<ExchangeHandle<TService, TStore>>();
            var tokens = Enumerable.Range(0, count).Select(_ => TokenFor(grant)).ToArray();
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task<bool> WorkerAsync(int index)
            {
                await start.Task.WaitAsync(Ct).ConfigureAwait(false);
                return await AttemptAsync(independent ? handles[index].Store : Store, grant.Key, grant.Record, tokens[index]).ConfigureAwait(false);
            }
            bool[] results;
            try
            {
                if (independent) for (int i = 0; i < count; i++)
                {
                    var handle = await Fixture.OpenHandle(Ct).ConfigureAwait(false);
                    handles.Add(handle);
                    Check(!ReferenceEquals(handle.Store, Store) && handles.Take(i).All(other => !ReferenceEquals(other.Store, handle.Store)));
                }
                var tasks = Enumerable.Range(0, count).Select(WorkerAsync).ToArray();
                start.SetResult();
                results = await Task.WhenAll(tasks).ConfigureAwait(false);
            }
            finally
            {
                static async Task CloseAsync(ExchangeHandle<TService, TStore> handle) => await handle.DisposeAsync().ConfigureAwait(false);
                await Task.WhenAll(handles.Select(CloseAsync)).ConfigureAwait(false);
            }
            Check(results.Count(won => won) == 1);
            await ClaimableAsync(grant, false).ConfigureAwait(false);
            Check(!await RevokeAsync(grant).ConfigureAwait(false));
            for (int i = 0; i < count; i++) await LiveAsync(tokens[i], results[i]).ConfigureAwait(false);
        }
        internal async Task ConflictAsync()
        {
            var grant = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var duplicate = NewSecret();
            var existing = new RefreshToken<TClient, TUser>(new(NewSecret(), Fixture.Client, Fixture.User), duplicate) { FamilyId = Guid.NewGuid().ToString("N") };
            await Store.SaveRefreshTokenAsync(existing, Ct).ConfigureAwait(false);
            var invalid = TokenFor(grant);
            var pair = new RefreshToken<TClient, TUser>(invalid, duplicate);
            bool failed = false;
            try { await ExchangeAsync(Store, grant.Key, grant.Record, new IssuedToken<TClient, TUser>.WithRefresh(pair)).ConfigureAwait(false); }
            catch (Exception error) when (error is not OperationCanceledException) { failed = true; }
            Check(failed);
            await ClaimableAsync(grant, true).ConfigureAwait(false);
            await LiveAsync(invalid, false).ConfigureAwait(false);
            await LiveAsync(existing.Token, true).ConfigureAwait(false);
            Check((await Store.GetRefreshTokenAsync(duplicate.Expose(), Ct).ConfigureAwait(false))?.FamilyId == existing.FamilyId);
            var retry = TokenFor(grant);
            Check(await AttemptAsync(Store, grant.Key, grant.Record, retry).ConfigureAwait(false));
            await LiveAsync(retry, true).ConfigureAwait(false);
        }
    }
    private sealed class CodeScenario<TClient, TUser>(ExchangeFixture<TClient, TUser, IAuthorizationCodeService<TClient, TUser>, IAuthorizationCodeTokenStore<TClient, TUser>> fixture, CancellationToken cancellationToken)
        : Scenario<TClient, TUser, IAuthorizationCodeService<TClient, TUser>, IAuthorizationCodeTokenStore<TClient, TUser>, AuthorizationCode<TClient, TUser>>(fixture, cancellationToken)
        where TClient : class, IClient where TUser : class, IUser
    {
        private static readonly string Verifier = new('a', 64);
        private const string Resource = "https://api.example.com/orders/%2F?Case=A";
        protected override async Task<Grant<AuthorizationCode<TClient, TUser>>> SaveAsync(IAuthorizationCodeService<TClient, TUser> service)
        {
            var key = await service.GenerateCodeAsync(Fixture.Client, Fixture.User, null, Ct).ConfigureAwait(false);
            var expiry = await service.ExpiresAtAsync(Fixture.Client, Fixture.User, null, Ct).ConfigureAwait(false);
            var record = await service.SaveAsync(new(key, expiry, Fixture.Client, Fixture.User) { Resource = Resource }, Ct).ConfigureAwait(false);
            Check(record.Resource == Resource);
            return new(key, record);
        }
        protected override Task<bool> RevokeAsync(Grant<AuthorizationCode<TClient, TUser>> grant) => Fixture.Primary.Service.RevokeAsync(grant.Key.Expose(), Ct);
        protected override Grant<AuthorizationCode<TClient, TUser>> Unknown()
        {
            var key = NewSecret();
            return new(key, new(key, Fixture.Clock.GetUtcNow().AddMinutes(5), Fixture.Client, Fixture.User) { Resource = Resource });
        }
        protected override async Task ClaimableAsync(Grant<AuthorizationCode<TClient, TUser>> grant, bool expected)
        {
            var found = await Fixture.Primary.Service.GetAsync(grant.Key.Expose(), Ct).ConfigureAwait(false);
            Check((found != null) == expected);
            if (found != null) Check(found.Resource == Resource);
        }
        protected override Task<CodeExchangeOutcome<TClient, TUser>> ExchangeAsync(IAuthorizationCodeTokenStore<TClient, TUser> store, Secret presented, AuthorizationCode<TClient, TUser> record, IssuedToken<TClient, TUser> issuance) =>
            store.ExchangeCodeAsync(presented.Expose(), record, issuance, Ct);
        protected override Token<TClient, TUser> TokenFor(Grant<AuthorizationCode<TClient, TUser>> grant, Secret? credential = null) =>
            new(credential ?? NewSecret(), Fixture.Client, Fixture.User) { AccessTokenExpiresAt = Fixture.Clock.GetUtcNow().AddMinutes(1), Code = grant.Key, Resource = grant.Record.Resource, CodeVerifierHash = Verifier };

        protected override async Task CheckIndexAsync(Grant<AuthorizationCode<TClient, TUser>> presented, Grant<AuthorizationCode<TClient, TUser>> other, Token<TClient, TUser> token)
        {
            Check(!await Store.RevokeCodeAsync(other.Key.Expose(), Fixture.Client, null, Ct).ConfigureAwait(false));
            await LiveAsync(token, true).ConfigureAwait(false);
            Check(await Store.RevokeCodeAsync(presented.Key.Expose(), Fixture.Client, null, Ct).ConfigureAwait(false));
            await LiveAsync(token, false).ConfigureAwait(false);
        }

        internal async Task ReplayAsync(bool verifier, bool wrong)
        {
            var grant = await SaveAsync(Fixture.Primary.Service).ConfigureAwait(false);
            var token = TokenFor(grant);
            Check(await AttemptAsync(Store, grant.Key, grant.Record, token).ConfigureAwait(false));
            await ClaimableAsync(grant, false).ConfigureAwait(false);
            Check(!await RevokeAsync(grant).ConfigureAwait(false));
            await LiveAsync(token, true).ConfigureAwait(false);
            if (wrong)
            {
                Check(!await Store.RevokeCodeAsync(grant.Key.Expose(), Fixture.Client, new string('b', 64), Ct).ConfigureAwait(false));
                await LiveAsync(token, true).ConfigureAwait(false);
            }
            Check(await Store.RevokeCodeAsync(grant.Key.Expose(), Fixture.Client, verifier ? Verifier : null, Ct).ConfigureAwait(false));
            await LiveAsync(token, false).ConfigureAwait(false);
        }
    }

    private sealed class DeviceScenario<TClient, TUser>(ExchangeFixture<TClient, TUser, IDeviceAuthorizationService<TClient, TUser>, IDeviceCodeTokenStore<TClient, TUser>> fixture, CancellationToken cancellationToken)
        : Scenario<TClient, TUser, IDeviceAuthorizationService<TClient, TUser>, IDeviceCodeTokenStore<TClient, TUser>, DeviceAuthorization<TClient, TUser>>(fixture, cancellationToken)
        where TClient : class, IClient where TUser : class, IUser
    {
        protected override async Task<Grant<DeviceAuthorization<TClient, TUser>>> SaveAsync(IDeviceAuthorizationService<TClient, TUser> service)
        {
            var device = await service.GenerateDeviceCodeAsync(Fixture.Client, null, Ct).ConfigureAwait(false);
            var user = await service.GenerateUserCodeAsync(Fixture.Client, null, Ct).ConfigureAwait(false);
            var deadline = await service.ExpiresAtAsync(Fixture.Client, null, Ct).ConfigureAwait(false);
            await service.SaveAsync(new(device, user, deadline, Fixture.Client, service.Interval), Ct).ConfigureAwait(false);
            await service.ApproveAsync(DeviceAuthorizationKey.ByUserCode(user), Fixture.User, null, Ct).ConfigureAwait(false);
            var approved = await service.GetByDeviceCodeAsync(device.Expose(), Ct).ConfigureAwait(false);
            Check(approved != null && approved.User?.Id == Fixture.User.Id);
            return new(device, approved, user);
        }
        protected override Task<bool> RevokeAsync(Grant<DeviceAuthorization<TClient, TUser>> grant) => Fixture.Primary.Service.RevokeAsync(DeviceAuthorizationKey.ByDeviceCode(grant.Key), Ct);
        protected override Grant<DeviceAuthorization<TClient, TUser>> Unknown()
        {
            var key = NewSecret();
            var user = NewSecret();
            return new(key, new(key, user, Fixture.Clock.GetUtcNow().AddMinutes(5), Fixture.Client, TimeSpan.Zero) { User = Fixture.User }, user);
        }
        protected override async Task ClaimableAsync(Grant<DeviceAuthorization<TClient, TUser>> grant, bool expected)
        {
            var service = Fixture.Primary.Service;
            var device = await service.GetByDeviceCodeAsync(grant.Key.Expose(), Ct).ConfigureAwait(false);
            var user = await service.GetByUserCodeAsync(grant.UserCode!.Expose(), Ct).ConfigureAwait(false);
            Check((device != null) == expected && (user != null) == expected);
            if (expected) Check(device?.User?.Id == Fixture.User.Id && user?.User?.Id == Fixture.User.Id);
        }
        protected override Task<CodeExchangeOutcome<TClient, TUser>> ExchangeAsync(IDeviceCodeTokenStore<TClient, TUser> store, Secret presented, DeviceAuthorization<TClient, TUser> record, IssuedToken<TClient, TUser> issuance) =>
            store.ExchangeDeviceCodeAsync(presented.Expose(), record, issuance, Ct);
        protected override Token<TClient, TUser> TokenFor(Grant<DeviceAuthorization<TClient, TUser>> grant, Secret? credential = null) =>
            new(credential ?? NewSecret(), Fixture.Client, Fixture.User) { AccessTokenExpiresAt = Fixture.Clock.GetUtcNow().AddMinutes(1) };
    }
}
