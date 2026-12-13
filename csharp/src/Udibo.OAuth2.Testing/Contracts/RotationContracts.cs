using System.Diagnostics.CodeAnalysis;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>A rotation store handle. Dispose it when the worker finishes.</summary>
/// <param name="Store">Refresh-capable store.</param>
/// <param name="Close">Releases this handle's resources.</param>
/// <example><code>
/// static async Task CloseAsync(RotationHandle&lt;IClient, IUser&gt; handle) =&gt;
///     await handle.DisposeAsync();
/// </code></example>
public sealed record RotationHandle<TClient, TUser>(IRefreshTokenStore<TClient, TUser> Store, Func<ValueTask>? Close = null) : IAsyncDisposable
    where TClient : class, IClient where TUser : class, IUser
{
    /// <inheritdoc/>
    public ValueTask DisposeAsync() => Close?.Invoke() ?? ValueTask.CompletedTask;
}

/// <summary>Isolated backing state with separate worker handles and a code replay capability.</summary>
/// <param name="Rotation">Primary refresh store.</param>
/// <param name="Codes">Code operations over the same state.</param>
/// <param name="OpenHandle">Opens a fresh worker. All workers share committed state.</param>
/// <param name="Client">Registered client.</param>
/// <param name="User">Registered resource owner.</param>
/// <param name="Clock">Store's injected time source.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;RotationFixture&lt;IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in RotationContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record RotationFixture<TClient, TUser>(IRefreshTokenStore<TClient, TUser> Rotation, IAuthorizationCodeTokenStore<TClient, TUser> Codes,
    Func<CancellationToken, Task<RotationHandle<TClient, TUser>>> OpenHandle, TClient Client, TUser User, TimeProvider Clock, Func<Task>? Cleanup = null)
    where TClient : class, IClient where TUser : class, IUser;

/// <summary>Shared rotation tests for stores that commit without an asynchronous gap after claiming.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;RotationFixture&lt;IClient, IUser&gt;&gt;&gt; create) =&gt;
///     RotationContracts.Cases(create);
/// </code></example>
public static class RotationContracts
{
    /// <summary>Creates isolated tests covering races, rollback, revocation and multi-handle durability.</summary>
    public static IReadOnlyList<ContractCase> Cases<TClient, TUser>(Func<CancellationToken, Task<RotationFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario<TClient, TUser>, Task> run) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try { await run(new(f, ct)).ConfigureAwait(false); }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            new ContractCase("[contract:token-rotation/independent-handles-not-covered]",
                "Not run across independent handles: a refresh token's survival and single rotation across workers is not covered (no openHandle)",
                "The C# kit opens independent handles and verifies the committed state after disposal."),
            Case("[contract:token-rotation/refuses-rotate-member-family-revoked]",
                "Refuses to rotate a member of a family revoked before it began",
                s=>s.RevokeAsync(End.Before)),
            Case("[contract:token-rotation/leaves-no-live-member-family]",
                "Leaves no live member when the family is revoked while a rotation is in flight",
                s=>s.RevokeAsync(End.Family)),
            Case("[contract:token-rotation/leaves-no-live-member-code]",
                "Leaves no live member when the code that issued the family is replayed while a rotation is in flight",
                s=>s.RevokeAsync(End.Code)),
            Case("[contract:token-rotation/leaves-no-live-member-users]",
                "Leaves no live member when the user's tokens are revoked while a rotation is in flight",
                s=>s.RevokeAsync(End.User)),
            Case("[contract:token-rotation/leaves-no-live-member-revoke]",
                "Leaves no live member when the rotated-out token is revoked while its rotation is in flight",
                s=>s.RevokeAsync(End.Parent)),
            Case("[contract:token-rotation/revokes-successor-rotation-committed-before]",
                "Revokes the successor of a rotation that committed before the family was revoked",
                s=>s.RevokeAsync(End.After)),
            Case("[contract:token-rotation/gives-concurrent-rotations-refresh-token]",
                "Gives concurrent rotations of one refresh token exactly one successor",
                s=>s.WorkersAsync(false,8)),
            Case("[contract:token-rotation/leaves-parent-live-persists-nothing]",
                "Leaves the parent live and persists nothing when the successor cannot be persisted",
                s=>s.ConflictAsync()),
            Case("[contract:token-rotation/independent-handles/rotates-token-after-writer-closes]",
                "independent handles: rotates a refresh token saved through one handle after that handle closes",
                s=>s.WorkersAsync(true,1)),
            Case("[contract:token-rotation/independent-handles/one-successor-n-handles]",
                "independent handles: gives a refresh token exactly one successor across 8 independent handles rotating it at once",
                s=>s.WorkersAsync(true,8))
        ]);
    }

    private enum End { Before, Family, Code, User, Parent, After }
    /// <summary>Verify rotation contention and rollback through an instrumented store.</summary>
    public static IReadOnlyList<ContractCase> Held<TClient, TUser>(Func<ClaimBarrier, CancellationToken, Task<RotationFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, bool? fault) => new(tag, rule, async ct =>
        {
            var barrier = new ClaimBarrier();
            var fixture = await create(barrier, ct).ConfigureAwait(false);
            try
            {
                var scenario = new Scenario<TClient, TUser>(fixture, ct);
                if (fault.HasValue) await scenario.HeldAsync(barrier, fault.Value).ConfigureAwait(false);
                else await scenario.IndependentAsync(barrier).ConfigureAwait(false);
            }
            finally { if (fixture.Cleanup != null) await fixture.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:token-rotation/does-not-hold-rotation-another]",
                "Does not hold a rotation in another family behind a held one",
                null),
            Case("[contract:token-rotation/refuses-second-rotation-starts-first]",
                "Refuses a second rotation that starts while the first is held after its claim",
                false),
            Case("[contract:token-rotation/rolls-claim-back-insert-fails]",
                "Rolls the claim back when the insert fails after it",
                true),
        ]);
    }

    private static void Check([DoesNotReturnIf(false)] bool condition)
    {
        if (!condition) throw new InvalidOperationException("Rotation contract failed.");
    }
    private sealed class Scenario<TClient, TUser>(RotationFixture<TClient, TUser> f, CancellationToken ct)
        where TClient : class, IClient where TUser : class, IUser
    {
        private static string Id() => Guid.NewGuid().ToString("N");
        private readonly string family = Id();
        private readonly Secret code = new(Id());
        private IRefreshTokenStore<TClient, TUser> Store => f.Rotation;
        private RefreshToken<TClient, TUser> Member(string? group = null, bool fromCode = false, Secret? refresh = null)
        {
            var token = new Token<TClient, TUser>(new(Id()), f.Client, f.User) { Code = fromCode ? code : null, AccessTokenExpiresAt = f.Clock.GetUtcNow().AddMinutes(5) };
            return new(token, refresh ?? new(Id())) { FamilyId = group ?? family, FamilyCreatedAt = f.Clock.GetUtcNow(), RefreshTokenExpiresAt = f.Clock.GetUtcNow().AddHours(1) };
        }

        private async Task VerifyAsync(RefreshToken<TClient, TUser> pair, bool expected)
        {
            var access = await Store.GetTokenAsync(pair.Token.AccessToken.Expose(), ct).ConfigureAwait(false);
            var refresh = await Store.GetRefreshTokenAsync(pair.Credential.Expose(), ct).ConfigureAwait(false);
            Check((access != null) == expected && (refresh != null) == expected);
            if (refresh != null) Check(refresh.FamilyId == pair.FamilyId && pair.Credential.Matches(refresh.Credential));
        }

        private async Task EndAsync(End mode, RefreshToken<TClient, TUser> parent)
        {
            switch (mode)
            {
                case End.Code:
                    Check(await f.Codes.RevokeCodeAsync(code.Expose(), f.Client, null, ct).ConfigureAwait(false));
                    break;
                case End.User:
                    Check(await Store.RevokeByUserAsync(f.User.Id, ct).ConfigureAwait(false));
                    break;
                case End.Parent:
                    var value = parent.Credential.Expose();
                    if (await Store.RevokeAsync(value, TokenTypeHint.RefreshToken, ct).ConfigureAwait(false)) break;
                    var old = await Store.GetRevokedRefreshTokenAsync(value, ct).ConfigureAwait(false);
                    Check(old?.RotatedAt != null && old.FamilyId == family);
                    Check(await Store.RevokeFamilyAsync(family, ct).ConfigureAwait(false));
                    break;
                default:
                    Check(await Store.RevokeFamilyAsync(family, ct).ConfigureAwait(false));
                    break;
            }
        }

        internal async Task HeldAsync(ClaimBarrier barrier, bool fault)
        {
            var parent = Member();
            var winner = Member();
            await Store.SaveRefreshTokenAsync(parent, ct).ConfigureAwait(false);
            if (fault)
            {
                await barrier.RollbackAsync(() => Store.RotateAsync(parent, winner, ct), ct).ConfigureAwait(false);
                await VerifyAsync(parent, true).ConfigureAwait(false);
                await VerifyAsync(winner, false).ConfigureAwait(false);
                Check(await Store.GetRevokedRefreshTokenAsync(parent.Credential.Expose(), ct).ConfigureAwait(false) == null);
                Check(await Store.GetRevokedRefreshTokenAsync(winner.Credential.Expose(), ct).ConfigureAwait(false) == null);
                winner = Member();
                Check((await Store.RotateAsync(parent, winner, ct).ConfigureAwait(false))?.Credential.Matches(winner.Credential) == true);
            }
            else
            {
                var loser = Member();
                var results = await barrier.RaceAsync(() => Store.RotateAsync(parent, winner, ct), () => Store.RotateAsync(parent, loser, ct), false, ct).ConfigureAwait(false);
                Check(results[0]?.Credential.Matches(winner.Credential) == true && results[1] == null);
                await VerifyAsync(loser, false).ConfigureAwait(false);
            }
            await VerifyAsync(parent, false).ConfigureAwait(false);
            await VerifyAsync(winner, true).ConfigureAwait(false);
        }
        internal async Task RevokeAsync(End mode)
        {
            var parent = Member(fromCode: mode == End.Code);
            var next = Member();
            await Store.SaveRefreshTokenAsync(parent, ct).ConfigureAwait(false);
            if (mode == End.Before)
            {
                await EndAsync(mode, parent).ConfigureAwait(false);
                Check(await Store.RotateAsync(parent, next, ct).ConfigureAwait(false) == null);
            }
            else if (mode == End.After)
            {
                Check((await Store.RotateAsync(parent, next, ct).ConfigureAwait(false))?.Credential.Matches(next.Credential) == true);
                await VerifyAsync(next, true).ConfigureAwait(false);
                await EndAsync(mode, parent).ConfigureAwait(false);
            }
            else
            {
                var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                async Task RaceAsync(bool rotate)
                {
                    await start.Task.WaitAsync(ct).ConfigureAwait(false);
                    if (!rotate) { await EndAsync(mode, parent).ConfigureAwait(false); return; }
                    var result = await Store.RotateAsync(parent, next, ct).ConfigureAwait(false);
                    Check(result == null || result.Credential.Matches(next.Credential));
                }
                var rotating = RaceAsync(true);
                var revoking = RaceAsync(false);
                start.SetResult();
                await Task.WhenAll(rotating, revoking).ConfigureAwait(false);
            }
            await VerifyAsync(parent, false).ConfigureAwait(false);
            await VerifyAsync(next, false).ConfigureAwait(false);
            Check(!await Store.HasLiveRefreshTokenAsync(family, ct).ConfigureAwait(false));
        }

        internal async Task WorkersAsync(bool independent, int count)
        {
            var parent = Member();
            if (independent)
            {
                var writer = await f.OpenHandle(ct).ConfigureAwait(false);
                await using (writer.ConfigureAwait(false))
                {
                    Check(!ReferenceEquals(Store, writer.Store));
                    await writer.Store.SaveRefreshTokenAsync(parent, ct).ConfigureAwait(false);
                }
            }
            else await Store.SaveRefreshTokenAsync(parent, ct).ConfigureAwait(false);
            var successors = Enumerable.Range(0, count).Select(_ => Member()).ToArray();
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var handles = new List<RotationHandle<TClient, TUser>>();
            async Task<bool> AttemptAsync(int index)
            {
                await start.Task.WaitAsync(ct).ConfigureAwait(false);
                var store = independent ? handles[index].Store : Store;
                var next = successors[index];
                var saved = await store.RotateAsync(parent, next, ct).ConfigureAwait(false);
                if (saved == null) return false;
                Check(saved.Credential.Matches(next.Credential));
                return true;
            }
            bool[] results;
            try
            {
                if (independent) for (int i = 0; i < count; i++)
                {
                    var handle = await f.OpenHandle(ct).ConfigureAwait(false);
                    handles.Add(handle);
                    Check(!ReferenceEquals(handle.Store, Store) && handles.Take(i).All(h => !ReferenceEquals(h.Store, handle.Store)));
                }
                var attempts = Enumerable.Range(0, count).Select(AttemptAsync).ToArray();
                start.SetResult();
                results = await Task.WhenAll(attempts).ConfigureAwait(false);
            }
            finally
            {
                static async Task CloseAsync(RotationHandle<TClient, TUser> handle) => await handle.DisposeAsync().ConfigureAwait(false);
                await Task.WhenAll(handles.Select(CloseAsync)).ConfigureAwait(false);
            }
            Check(results.Count(won => won) == 1);
            await VerifyAsync(parent, false).ConfigureAwait(false);
            for (int i = 0; i < count; i++) await VerifyAsync(successors[i], results[i]).ConfigureAwait(false);
        }

        internal async Task IndependentAsync(ClaimBarrier barrier)
        {
            var other = Id();
            var first = Member();
            var second = Member(other);
            await Store.SaveRefreshTokenAsync(first, ct).ConfigureAwait(false);
            await Store.SaveRefreshTokenAsync(second, ct).ConfigureAwait(false);
            var a = Member();
            var b = Member(other);
            var results = await barrier.RaceAsync(() => Store.RotateAsync(first, a, ct), () => Store.RotateAsync(second, b, ct), true, ct).ConfigureAwait(false);
            Check(results[0]?.Credential.Matches(a.Credential) == true && results[1]?.Credential.Matches(b.Credential) == true);
            await VerifyAsync(a, true).ConfigureAwait(false);
            await VerifyAsync(b, true).ConfigureAwait(false);
        }

        internal async Task ConflictAsync()
        {
            var parent = Member();
            var existing = Member(Id());
            await Store.SaveRefreshTokenAsync(parent, ct).ConfigureAwait(false);
            await Store.SaveRefreshTokenAsync(existing, ct).ConfigureAwait(false);
            var conflict = Member(refresh: existing.Credential);
            RefreshToken<TClient, TUser>? invalid = null;
            try { invalid = await Store.RotateAsync(parent, conflict, ct).ConfigureAwait(false); }
            catch (Exception error) when (error is not OperationCanceledException) { /* Drivers signal uniqueness violations with different exception types. */ }
            Check(invalid == null);
            await VerifyAsync(existing, true).ConfigureAwait(false);
            await VerifyAsync(parent, true).ConfigureAwait(false);
            Check(await Store.GetTokenAsync(conflict.Token.AccessToken.Expose(), ct).ConfigureAwait(false) == null);
            Check(await Store.GetRevokedRefreshTokenAsync(parent.Credential.Expose(), ct).ConfigureAwait(false) == null);
            var retry = Member();
            Check((await Store.RotateAsync(parent, retry, ct).ConfigureAwait(false))?.Credential.Matches(retry.Credential) == true);
            await VerifyAsync(retry, true).ConfigureAwait(false);
        }
    }
}
