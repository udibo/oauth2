using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>One isolated link store, its clock, and valid subjects for the target backend.</summary>
/// <param name="Store">Storage under test.</param>
/// <param name="Clock">Time source used by storage.</param>
/// <param name="Subject">Primary subject.</param>
/// <param name="OtherSubject">Independent subject.</param>
/// <param name="Cleanup">Optional fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;TokenFlowFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in TokenFlowContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record TokenFlowFixture(ITokenFlowStore Store, TimeProvider Clock, string Subject = "user-1", string OtherSubject = "user-2", Func<Task>? Cleanup = null);

/// <summary>Framework-neutral contracts for the link store.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;TokenFlowFixture&gt;&gt; create) =&gt;
///     TokenFlowContracts.Cases(create);
/// </code></example>
public static class TokenFlowContracts
{
    /// <summary>Build all shared cases, each with fresh fixture state.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<TokenFlowFixture>> create)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task<bool>> body) => new(tag, rule, async ct =>
        {
            var fixture = await create(ct).ConfigureAwait(false);
            try
            {
                if (fixture.Subject == fixture.OtherSubject || !await body(new(fixture, ct)).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            }
            finally { if (fixture.Cleanup != null) await fixture.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:token-flow-store/save-get/returns-null-unknown-token-hash]",
                "save / get: returns null for an unknown token hash",
                s=>s.UnknownAsync()),
            Case("[contract:token-flow-store/save-get/round-trips-every-field-saved]",
                "save / get: round-trips every field of a saved record",
                s=>s.RoundTripAsync(false)),
            Case("[contract:token-flow-store/save-get/returns-expired-record-rather-than]",
                "save / get: returns an expired record rather than hiding it",
                s=>s.ExpiredAsync()),
            Case("[contract:token-flow-store/save-get/keeps-records-different-hashes-independent]",
                "save / get: keeps records with different hashes independent",
                s=>s.IndependentAsync()),
            Case("[contract:token-flow-store/markconsumed/claims-live-record-stamps]",
                "markConsumed: claims a live record and stamps it",
                s=>s.StampAsync(false)),
            Case("[contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping]",
                "markConsumed: refuses a record already consumed, keeping the first stamp",
                s=>s.StampAsync(true)),
            Case("[contract:token-flow-store/markconsumed/refuses-unknown-token-hash]",
                "markConsumed: refuses an unknown token hash",
                s=>s.UnknownClaimAsync()),
            Case("[contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent]",
                "markConsumed: claims a token for exactly one of several concurrent redemptions",
                s=>s.RaceAsync(false)),
            Case("[contract:token-flow-store/markconsumed/claims-both-tokens-two-different]",
                "markConsumed: claims both tokens when two different ones are redeemed concurrently",
                s=>s.RaceAsync(true)),
            Case("[contract:token-flow-store/replacepending/replaces-pairs-pending-records-new]",
                "replacePending: replaces the pair's pending records with the new one",
                s=>s.ReplaceAsync(false)),
            Case("[contract:token-flow-store/replacepending/round-trips-every-field-new]",
                "replacePending: round-trips every field of the new record",
                s=>s.RoundTripAsync(true)),
            Case("[contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects]",
                "replacePending: keeps consumed records, other subjects and other purposes",
                s=>s.IsolateAsync(true)),
            Case("[contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements]",
                "replacePending: leaves exactly one of several concurrent replacements pending",
                s=>s.ReplaceAsync(true)),
            Case("[contract:token-flow-store/deletebysubject/drops-pending-tokens]",
                "deleteBySubject: drops the pending tokens for one (purpose, subject)",
                s=>s.DropAsync(2)),
            Case("[contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes]",
                "deleteBySubject: leaves other subjects and other purposes alone",
                s=>s.IsolateAsync(false)),
            Case("[contract:token-flow-store/deletebysubject/no-op-pair-has-no]",
                "deleteBySubject: is a no-op when the pair has no tokens",
                s=>s.DropAsync(0)),
            Case("[contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so]",
                "deleteBySubject: keeps an already-consumed record so it still reads as consumed",
                s=>s.DropAsync(1))
        ]);
    }

    private sealed class Scenario(TokenFlowFixture f, CancellationToken ct)
    {
        private readonly string key = Guid.NewGuid().ToString("N");
        private readonly DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(f.Clock.GetUtcNow().ToUnixTimeMilliseconds());
        private static TokenPurpose Purpose => TokenPurpose.PasswordReset;
        private string Hash(int n) => $"hash-{n}-{key}";
        private TokenFlowRecord Record(int n, int lifetime = 60, bool other = false, bool verify = false) => new()
        {
            TokenHash = Hash(n),
            Purpose = verify ? TokenPurpose.EmailVerification : Purpose,
            Subject = other ? f.OtherSubject : f.Subject,
            CreatedAt = now.AddSeconds(-1),
            ExpiresAt = now.AddSeconds(lifetime),
            Data = new JsonObject { ["email"] = "user@example.com", ["binding"] = "a-sign-in-link-binding", ["nested"] = new JsonObject { ["list"] = new JsonArray(1, "two") } }
        };
        private Task<TokenFlowRecord?> GetAsync(int i) => f.Store.GetAsync(Hash(i), ct);
        private Task SaveAsync(int i) => f.Store.SaveAsync(Record(i), ct);
        private Task<bool> ClaimAsync(int i, int offset = 0) => f.Store.MarkConsumedAsync(Hash(i), now.AddMilliseconds(offset), ct);
        private Task DeleteAsync() => f.Store.DeleteBySubjectAsync(Purpose, f.Subject, ct);
        internal async Task<bool> UnknownAsync() => await GetAsync(1).ConfigureAwait(false) == null;
        internal async Task<bool> RoundTripAsync(bool replace)
        {
            var expected = Record(1, replace ? 120 : 60);
            if (replace) { await SaveAsync(2).ConfigureAwait(false); await f.Store.ReplacePendingAsync(Record(1, 120), ct).ConfigureAwait(false); }
            else await SaveAsync(1).ConfigureAwait(false);
            var row = await GetAsync(1).ConfigureAwait(false);
            return row != null && row.TokenHash == expected.TokenHash && row.Purpose == expected.Purpose && row.Subject == expected.Subject &&
                row.CreatedAt == expected.CreatedAt && row.ExpiresAt == expected.ExpiresAt && row.ConsumedAt == null && JsonNode.DeepEquals(expected.Data, row.Data);
        }
        internal async Task<bool> ExpiredAsync()
        {
            await f.Store.SaveAsync(Record(1, -1), ct).ConfigureAwait(false);
            return (await GetAsync(1).ConfigureAwait(false))?.ExpiresAt == now.AddSeconds(-1);
        }
        internal async Task<bool> IndependentAsync()
        {
            await SaveAsync(1).ConfigureAwait(false);
            await SaveAsync(2).ConfigureAwait(false);
            return (await GetAsync(1).ConfigureAwait(false))?.TokenHash == Hash(1) && (await GetAsync(2).ConfigureAwait(false))?.TokenHash == Hash(2);
        }
        internal async Task<bool> StampAsync(bool twice)
        {
            await SaveAsync(1).ConfigureAwait(false);
            if (!await ClaimAsync(1).ConfigureAwait(false)) return false;
            if (twice && await ClaimAsync(1, 5000).ConfigureAwait(false)) return false;
            return (await GetAsync(1).ConfigureAwait(false))?.ConsumedAt == now;
        }
        internal async Task<bool> UnknownClaimAsync() => !await ClaimAsync(1).ConfigureAwait(false);
        internal async Task<bool> RaceAsync(bool distinct)
        {
            await SaveAsync(1).ConfigureAwait(false);
            if (distinct) await SaveAsync(2).ConfigureAwait(false);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = Enumerable.Range(0, distinct ? 2 : 8).Select(async i => { await start.Task.ConfigureAwait(false); return await ClaimAsync(distinct ? i + 1 : 1, i).ConfigureAwait(false); }).ToArray();
            start.SetResult();
            var results = await Task.WhenAll(calls).ConfigureAwait(false);
            return results.Count(x => x) == (distinct ? 2 : 1) && (await GetAsync(1).ConfigureAwait(false))?.ConsumedAt == now.AddMilliseconds(Array.IndexOf(results, true)) &&
                (!distinct || (await GetAsync(2).ConfigureAwait(false))?.ConsumedAt != null);
        }
        internal async Task<bool> ReplaceAsync(bool concurrent)
        {
            if (!concurrent) await SaveAsync(0).ConfigureAwait(false);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var ids = Enumerable.Range(1, concurrent ? 8 : 1).ToArray();
            var calls = ids.Select(async i => { await start.Task.ConfigureAwait(false); await f.Store.ReplacePendingAsync(Record(i), ct).ConfigureAwait(false); }).ToArray();
            start.SetResult();
            await Task.WhenAll(calls).ConfigureAwait(false);
            if (await GetAsync(0).ConfigureAwait(false) != null) return false;
            int live = 0;
            foreach (var i in ids)
            {
                if (await GetAsync(i).ConfigureAwait(false) is not { } record) continue;
                if (record.ConsumedAt != null || record.TokenHash != Hash(i)) return false;
                live++;
            }
            return live == 1;
        }
        internal async Task<bool> IsolateAsync(bool replace)
        {
            await SaveAsync(1).ConfigureAwait(false);
            if (!await ClaimAsync(1).ConfigureAwait(false)) return false;
            await f.Store.SaveAsync(Record(2, other: true), ct).ConfigureAwait(false);
            await f.Store.SaveAsync(Record(3, verify: true), ct).ConfigureAwait(false);
            await SaveAsync(5).ConfigureAwait(false);
            if (replace) await f.Store.ReplacePendingAsync(Record(4), ct).ConfigureAwait(false);
            else await DeleteAsync().ConfigureAwait(false);
            return await GetAsync(5).ConfigureAwait(false) == null && (await GetAsync(1).ConfigureAwait(false))?.ConsumedAt == now &&
                (await GetAsync(2).ConfigureAwait(false))?.Subject == f.OtherSubject && (await GetAsync(3).ConfigureAwait(false))?.Purpose == TokenPurpose.EmailVerification;
        }
        internal async Task<bool> DropAsync(int count)
        {
            if (count == 0)
            {
                await SaveAsync(1).ConfigureAwait(false);
                await f.Store.DeleteBySubjectAsync(Purpose, f.OtherSubject, ct).ConfigureAwait(false);
                return (await GetAsync(1).ConfigureAwait(false))?.TokenHash == Hash(1);
            }
            for (int i = 1; i <= count; i++) await SaveAsync(i).ConfigureAwait(false);
            if (count == 1)
            {
                await SaveAsync(2).ConfigureAwait(false);
                if (!await ClaimAsync(2).ConfigureAwait(false)) return false;
            }
            await DeleteAsync().ConfigureAwait(false);
            return await UnknownAsync().ConfigureAwait(false) && (count == 1 ? (await GetAsync(2).ConfigureAwait(false))?.ConsumedAt == now : await GetAsync(2).ConfigureAwait(false) == null);
        }
    }
}
