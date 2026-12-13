using System.Diagnostics.CodeAnalysis;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Independent access to one pending-request namespace.</summary>
/// <param name="Storage">Store used by this worker.</param>
/// <param name="Close">Optional cleanup on disposal.</param>
/// <example><code>
/// static async Task ReadAsync(AuthRequestFixture fixture)
/// {
///     await using AuthRequestHandle handle = fixture.Primary;
///     IAuthRequestStorage storage = handle.Storage;
/// }
/// </code></example>
public sealed record AuthRequestHandle(IAuthRequestStorage Storage, Func<ValueTask>? Close = null) : IAsyncDisposable
{
    /// <inheritdoc/>
    public ValueTask DisposeAsync() => Close?.Invoke() ?? ValueTask.CompletedTask;
}

/// <summary>Fresh authorization request storage and independent worker factory.</summary>
/// <param name="Primary">First worker.</param>
/// <param name="OpenHandle">Opens another worker with the same backing state.</param>
/// <param name="Clock">Time source shared with the store.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;AuthRequestFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in AuthRequestContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record AuthRequestFixture(AuthRequestHandle Primary, Func<CancellationToken, Task<AuthRequestHandle>> OpenHandle, TimeProvider Clock);

/// <summary>Storage contracts for private and shared pending sign-in state.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;AuthRequestFixture&gt;&gt; create) =&gt;
///     AuthRequestContracts.Cases(create);
/// </code></example>
public static class AuthRequestContracts
{
    /// <summary>Builds common storage and atomic take cases. Shared stores preserve live records on clear.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<AuthRequestFixture>> create, bool shared = false)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task> run) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            await using (f.Primary.ConfigureAwait(false)) await run(new(f, ct)).ConfigureAwait(false);
        });
        var cases = new List<ContractCase>{
            Case("[contract:auth-request-storage/set-get-delete/returns-null-unknown-state]",
                "set / get / delete / clear: returns null for an unknown state",
                s=>s.MissingAsync(false)),
            Case("[contract:auth-request-storage/set-get-delete/round-trips-every-field-stored]",
                "set / get / delete / clear: round-trips every field of a stored record",
                s=>s.ReadAsync(false,false)),
            Case("[contract:auth-request-storage/set-get-delete/returns-recorded-maxage-null-null]",
                "set / get / delete / clear: returns a recorded maxAge of null as null, not as an absent field",
                s=>s.ReadAsync(true,false)),
            Case("[contract:auth-request-storage/set-get-delete/keeps-records-under-different-states]",
                "set / get / delete / clear: keeps records under different states independent",
                s=>s.DistinctAsync(false,false)),
            Case("[contract:auth-request-storage/set-get-delete/deletes-record-leaves-others]",
                "set / get / delete / clear: deletes one record and leaves the others",
                s=>s.DistinctAsync(true,false)),
            Case("[contract:auth-request-storage/take/implemented]",
                "take: is implemented",
                s=>s.WorkersAsync(false,1)),
            Case("[contract:auth-request-storage/take/returns-record-removes]",
                "take: returns the record and removes it",
                s=>s.ReadAsync(false,true)),
            Case("[contract:auth-request-storage/take/returns-null-unknown-state]",
                "take: returns null for an unknown state",
                s=>s.MissingAsync(true)),
            Case("[contract:auth-request-storage/take/hands-record-exactly-n-concurrent]",
                "take: hands one record to exactly one of several concurrent takes",
                s=>s.WorkersAsync(false,8)),
            Case("[contract:auth-request-storage/take/hands-each-record-own-taker]",
                "take: hands each record to its own taker when two states are taken concurrently",
                s=>s.DistinctAsync(false,true)),
            new ContractCase("[contract:auth-request-storage/take-not-implemented-two-callbacks]",
                "Take is not atomic — two callbacks racing on one state can both redeem it (atomicTake: false)",
                "C# requires atomic take."),
            Case("[contract:auth-request-storage/independent-handles/keeps-record-after-writer-closes]",
                "independent handles: keeps a record written through one handle after that handle closes",
                s=>s.WorkersAsync(true,1)),
            Case("[contract:auth-request-storage/independent-handles/hands-record-exactly-n-handles]",
                "independent handles: hands a record to exactly one of 8 independent handles taking it at once",
                s=>s.WorkersAsync(true,8)),
            new ContractCase("[contract:auth-request-storage/independent-handles-not-covered]",
                "Not run across independent handles: a record's survival and single redemption across workers is not covered (no openHandle)",
                "C# runs the independent handle cases."),
        };
        if (shared)
        {
            cases.Add(Case("[contract:auth-request-storage/set-get-delete/leaves-every-progress-record-place]",
                "set / get / delete / clear: leaves every in-progress record in place (clear: \"scoped\")",
                s => s.ClearAsync(true, false)));
            cases.Add(Case("[contract:auth-request-storage/set-get-delete/removes-record-past-any-lifetime]",
                "set / get / delete / clear: removes a record past any lifetime (clear: \"scoped\")",
                s => s.ClearAsync(true, true)));
        }
        else cases.Add(Case("[contract:auth-request-storage/set-get-delete/clears-every-record]",
                "set / get / delete / clear: clears every record",
                s => s.ClearAsync(false, false)));
        return cases.AsReadOnly();
    }
    private static void Check([DoesNotReturnIf(false)] bool condition)
    {
        if (!condition) throw new InvalidOperationException("Authorization request storage contract failed.");
    }
    private sealed class Scenario(AuthRequestFixture f, CancellationToken ct)
    {
        private IAuthRequestStorage Store => f.Primary.Storage;
        private static string State() => Guid.NewGuid().ToString("N");
        private AuthRequestRecord Record(bool omit = false, bool stale = false) => new(new(State()), stale ? f.Clock.GetUtcNow().AddDays(-365) : f.Clock.GetUtcNow())
        {
            ReturnTo = "/dashboard",
            Scope = Scope.Parse("openid profile"),
            MaxAge = omit ? Presence<long>.Null : Presence<long>.FromValue(300),
            ScopeForwarded = !omit,
            ReplacesSession = new(State())
        };
        private static void Same(AuthRequestRecord expected, AuthRequestRecord? actual)
        {
            Check(actual != null && actual.CodeVerifier.Matches(expected.CodeVerifier) && actual.ReplacesSession?.Matches(expected.ReplacesSession!) == true &&
                actual.MaxAge == expected.MaxAge && actual.ScopeForwarded == expected.ScopeForwarded && actual.ReturnTo == expected.ReturnTo &&
                actual.Scope?.ToString() == expected.Scope?.ToString() && actual.CreatedAt.ToUnixTimeMilliseconds() == expected.CreatedAt.ToUnixTimeMilliseconds());
        }
        internal async Task MissingAsync(bool take)
        {
            string state = State();
            Check(await (take ? Store.TakeAsync(state, ct) : Store.GetAsync(state, ct)).ConfigureAwait(false) == null);
        }
        internal async Task ReadAsync(bool omit, bool take)
        {
            string state = State();
            var record = Record(omit);
            await Store.SetAsync(state, record, ct).ConfigureAwait(false);
            Same(record, await Store.GetAsync(state, ct).ConfigureAwait(false));
            if (take)
            {
                Same(record, await Store.TakeAsync(state, ct).ConfigureAwait(false));
                Check(await Store.GetAsync(state, ct).ConfigureAwait(false) == null);
                Check(await Store.TakeAsync(state, ct).ConfigureAwait(false) == null);
            }
        }
        internal async Task DistinctAsync(bool delete, bool race)
        {
            string a = State(), b = State();
            var first = Record();
            var second = Record(true);
            await Store.SetAsync(a, first, ct).ConfigureAwait(false);
            await Store.SetAsync(b, second, ct).ConfigureAwait(false);
            if (race)
            {
                var results = await Task.WhenAll(Task.Run(() => Store.TakeAsync(a, ct), ct), Task.Run(() => Store.TakeAsync(b, ct), ct)).ConfigureAwait(false);
                Same(first, results[0]);
                Same(second, results[1]);
                Check(await Store.GetAsync(a, ct).ConfigureAwait(false) == null && await Store.GetAsync(b, ct).ConfigureAwait(false) == null);
                return;
            }
            if (delete)
            {
                await Store.DeleteAsync(a, ct).ConfigureAwait(false);
                Check(await Store.GetAsync(a, ct).ConfigureAwait(false) == null);
            }
            else Same(first, await Store.GetAsync(a, ct).ConfigureAwait(false));
            Same(second, await Store.GetAsync(b, ct).ConfigureAwait(false));
        }
        internal async Task ClearAsync(bool shared, bool stale)
        {
            string a = State(), b = State();
            var first = Record(stale: stale);
            var second = Record(true);
            await Store.SetAsync(a, first, ct).ConfigureAwait(false);
            await Store.SetAsync(b, second, ct).ConfigureAwait(false);
            await Store.ClearAsync(ct).ConfigureAwait(false);
            var left = await Store.GetAsync(a, ct).ConfigureAwait(false);
            var right = await Store.GetAsync(b, ct).ConfigureAwait(false);
            if (!shared || stale) Check(left == null); else Same(first, left);
            if (shared) Same(second, right); else Check(right == null);
            if (shared && !stale) Same(first, await Store.TakeAsync(a, ct).ConfigureAwait(false));
        }
        internal async Task WorkersAsync(bool independent, int count)
        {
            string state = State();
            var expected = Record();
            if (independent)
            {
                var writer = await f.OpenHandle(ct).ConfigureAwait(false);
                await using (writer.ConfigureAwait(false))
                {
                    Check(!ReferenceEquals(writer.Storage, Store));
                    await writer.Storage.SetAsync(state, expected, ct).ConfigureAwait(false);
                }
            }
            else await Store.SetAsync(state, expected, ct).ConfigureAwait(false);
            Same(expected, await Store.GetAsync(state, ct).ConfigureAwait(false));
            var handles = new List<AuthRequestHandle>();
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            async Task<AuthRequestRecord?> AttemptAsync(int index)
            {
                await start.Task.WaitAsync(ct).ConfigureAwait(false);
                return await (independent ? handles[index].Storage : Store).TakeAsync(state, ct).ConfigureAwait(false);
            }
            try
            {
                if (independent) for (int i = 0; i < count; i++)
                {
                    var handle = await f.OpenHandle(ct).ConfigureAwait(false);
                    handles.Add(handle);
                    Same(expected, await handle.Storage.GetAsync(state, ct).ConfigureAwait(false));
                    Check(!ReferenceEquals(handle.Storage, Store) && handles.Take(i).All(h => !ReferenceEquals(h.Storage, handle.Storage)));
                }
                var attempts = Enumerable.Range(0, count).Select(AttemptAsync).ToArray();
                start.SetResult();
                var results = await Task.WhenAll(attempts).ConfigureAwait(false);
                Same(expected, results.Single(record => record != null));
            }
            finally
            {
                static async Task CloseAsync(AuthRequestHandle handle) => await handle.DisposeAsync().ConfigureAwait(false);
                await Task.WhenAll(handles.Select(CloseAsync)).ConfigureAwait(false);
            }
            Check(await Store.GetAsync(state, ct).ConfigureAwait(false) == null);
            Check(await Store.TakeAsync(state, ct).ConfigureAwait(false) == null);
        }
    }
}
