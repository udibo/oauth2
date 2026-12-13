using System.Collections.Immutable;
using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>One isolated MFA store, and valid subjects for the target backend.</summary>
/// <param name="Store">Storage under test.</param>
/// <param name="Subject">Primary subject.</param>
/// <param name="OtherSubject">Independent subject.</param>
/// <param name="Cleanup">Optional fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;MfaFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in MfaContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record MfaFixture(IMfaStore Store, string Subject = "user-1", string OtherSubject = "user-2", Func<Task>? Cleanup = null);

/// <summary>Framework-neutral contracts for the MFA store.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;MfaFixture&gt;&gt; create) =&gt;
///     MfaContracts.Cases(create);
/// </code></example>
public static class MfaContracts
{
    /// <summary>Build all shared cases, each with fresh fixture state.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<MfaFixture>> create)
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
            Case("[contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record]",
                "getTotp / setPendingTotp: returns undefined for a user with no record",
                s=>s.EmptyAsync()),
            Case("[contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating]",
                "getTotp / setPendingTotp: stores a pending secret without activating it",
                s=>s.PendingOnlyAsync(false,false)),
            Case("[contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret]",
                "getTotp / setPendingTotp: replaces a previous pending secret",
                s=>s.PendingOnlyAsync(true,false)),
            Case("[contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment]",
                "getTotp / setPendingTotp: keeps an active credential when a new enrollment starts",
                s=>s.BothAsync()),
            Case("[contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate]",
                "getTotp / setPendingTotp: keeps each user's record separate",
                s=>s.SeparateAsync()),
            Case("[contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears]",
                "activateTotp: promotes the matching pending secret and clears it",
                s=>s.PromoteAsync(1)),
            Case("[contract:mfa-store/activatetotp/refuses-user-has-no-pending]",
                "activateTotp: refuses when the user has no pending secret",
                s=>s.NoPendingAsync()),
            Case("[contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced]",
                "activateTotp: refuses a secret a newer enrollment replaced, changing nothing",
                s=>s.PendingOnlyAsync(true,true)),
            Case("[contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations]",
                "activateTotp: activates for exactly one of several concurrent confirmations",
                s=>s.PromoteAsync(8)),
            Case("[contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments]",
                "activateTotp: activates for exactly one of two concurrent enrollments",
                s=>s.PromoteAsync(2)),
            Case("[contract:mfa-store/cleartotp/removes-active-credential-any-pending]",
                "clearTotp: removes the active credential and any pending secret",
                s=>s.ClearAsync(true)),
            Case("[contract:mfa-store/cleartotp/no-op-user-no-record]",
                "clearTotp: is a no-op for a user with no record",
                s=>s.ClearAsync(false)),
            Case("[contract:mfa-store/advancelaststep/advances-higher-step]",
                "advanceLastStep: advances to a higher step",
                s=>s.StepAsync(101)),
            Case("[contract:mfa-store/advancelaststep/refuses-step-already-spent]",
                "advanceLastStep: refuses the step already spent",
                s=>s.StepAsync(100)),
            Case("[contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard]",
                "advanceLastStep: refuses an earlier step, leaving the guard where it was",
                s=>s.StepAsync(99)),
            Case("[contract:mfa-store/advancelaststep/refuses-user-no-record]",
                "advanceLastStep: refuses for a user with no record",
                s=>s.AbsentAsync()),
            Case("[contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims]",
                "advanceLastStep: admits exactly one of several concurrent claims on the same step",
                s=>s.ConcurrentAsync(false)),
            Case("[contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims]",
                "advanceLastStep: never regresses under concurrent claims on different steps",
                s=>s.ConcurrentAsync(true)),
            Case("[contract:mfa-store/recovery-hashes-user/reads-none-redeems-none]",
                "recovery hashes for a user without a credential: reads none and redeems none",
                s=>s.NoHashesAsync(false)),
            Case("[contract:mfa-store/recovery-hashes/returns-empty-list-user-none]",
                "recovery hashes: returns an empty list for a user with none",
                s=>s.NoHashesAsync(true)),
            Case("[contract:mfa-store/recovery-hashes/replaces-stored-set-exactly]",
                "recovery hashes: replaces the stored set exactly",
                s=>s.ReplaceAsync(false)),
            Case("[contract:mfa-store/recovery-hashes/clears-set-given-empty-list]",
                "recovery hashes: clears the set when given an empty list",
                s=>s.ReplaceAsync(true)),
            Case("[contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate]",
                "recovery hashes: keeps each user's codes separate",
                s=>s.IsolationAsync()),
            Case("[contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards]",
                "recovery hashes: burns a consumed hash and refuses it afterwards",
                s=>s.RedeemAsync(true)),
            Case("[contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored]",
                "recovery hashes: refuses a hash that was never stored",
                s=>s.RedeemAsync(false)),
            Case("[contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent]",
                "recovery hashes: burns a code for exactly one of several concurrent redemptions",
                s=>s.RaceRecoveryAsync(false)),
            Case("[contract:mfa-store/recovery-hashes/burns-both-codes-two-different]",
                "recovery hashes: burns both codes when two different ones are redeemed concurrently",
                s=>s.RaceRecoveryAsync(true))
        ]);
    }
    private sealed class Scenario(MfaFixture fixture, CancellationToken ct)
    {
        private readonly IMfaStore store = fixture.Store;
        private readonly string user = fixture.Subject;
        private readonly string other = fixture.OtherSubject;
        private readonly Secret a = new("AAAAAAAAAAAAAAAA"), b = new("BBBBBBBBBBBBBBBB");
        private Task<MfaTotpRecord?> ReadAsync() => store.GetTotpAsync(user, ct);
        private Task PendingAsync(Secret key) => store.SetPendingTotpAsync(user, key, ct);
        private Task<bool> ConfirmAsync(Secret key, long number) => store.ActivateTotpAsync(user, key, number, [], ct);
        private Task<bool> AdvanceAsync(long number) => store.AdvanceLastStepAsync(user, a, number, ct);
        private async Task SeedAsync(string subject, long number = 100)
        {
            await store.SetPendingTotpAsync(subject, a, ct).ConfigureAwait(false);
            if (!await store.ActivateTotpAsync(subject, a, number, [], ct).ConfigureAwait(false)) throw new InvalidOperationException("Could not seed active credential.");
        }
        private static async Task<int> RaceAsync(int count, Func<int, Task<bool>> claim)
        {
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var tasks = Enumerable.Range(0, count).Select(async index =>
            {
                await start.Task.ConfigureAwait(false);
                return await claim(index).ConfigureAwait(false);
            }).ToArray();
            start.SetResult();
            return (await Task.WhenAll(tasks).ConfigureAwait(false)).Count(won => won);
        }
        public async Task<bool> EmptyAsync() => await ReadAsync().ConfigureAwait(false) is null;
        public async Task<bool> PendingOnlyAsync(bool replace, bool stale)
        {
            await PendingAsync(a).ConfigureAwait(false);
            if (replace) await PendingAsync(b).ConfigureAwait(false);
            if (stale && await ConfirmAsync(a, 42).ConfigureAwait(false)) return false;
            var row = await ReadAsync().ConfigureAwait(false);
            return row is { SecretBase32: null, LastStep: null } && row.PendingSecretBase32?.Matches(replace ? b : a) == true;
        }
        public async Task<bool> BothAsync()
        {
            await SeedAsync(user).ConfigureAwait(false);
            await PendingAsync(b).ConfigureAwait(false);
            var row = await ReadAsync().ConfigureAwait(false);
            return row?.SecretBase32?.Matches(a) == true && row.LastStep == 100 && row.PendingSecretBase32?.Matches(b) == true;
        }
        public async Task<bool> SeparateAsync()
        {
            await PendingAsync(a).ConfigureAwait(false);
            return await store.GetTotpAsync(other, ct).ConfigureAwait(false) is null;
        }
        public async Task<bool> PromoteAsync(int count)
        {
            await PendingAsync(count == 2 ? b : a).ConfigureAwait(false);
            int winner = -1;
            int wins = await RaceAsync(count, async i =>
            {
                int number = count switch { 1 => 42, 2 => i == 0 ? 10 : 20, _ => 10 + i };
                if (!await ConfirmAsync(count == 2 && i == 1 ? b : a, number).ConfigureAwait(false)) return false;
                Interlocked.Exchange(ref winner, number);
                return true;
            }).ConfigureAwait(false);
            var row = await ReadAsync().ConfigureAwait(false);
            return wins == 1 && row?.SecretBase32?.Matches(count == 2 ? b : a) == true && row.PendingSecretBase32 is null && row.LastStep == winner;
        }
        public async Task<bool> NoPendingAsync() => !await ConfirmAsync(a, 42).ConfigureAwait(false) && await EmptyAsync().ConfigureAwait(false);
        public async Task<bool> ClearAsync(bool active)
        {
            if (active && !await BothAsync().ConfigureAwait(false)) return false;
            await store.ClearTotpAsync(user, ct).ConfigureAwait(false);
            return await EmptyAsync().ConfigureAwait(false);
        }
        public async Task<bool> StepAsync(long number)
        {
            await SeedAsync(user).ConfigureAwait(false);
            return await AdvanceAsync(number).ConfigureAwait(false) == (number > 100) && (await ReadAsync().ConfigureAwait(false))?.LastStep == Math.Max(number, 100);
        }
        public async Task<bool> AbsentAsync()
        {
            await SeedAsync(user).ConfigureAwait(false);
            return !await store.AdvanceLastStepAsync(other, a, 1, ct).ConfigureAwait(false) && await store.GetTotpAsync(other, ct).ConfigureAwait(false) is null;
        }
        public async Task<bool> ConcurrentAsync(bool mixed)
        {
            await SeedAsync(user).ConfigureAwait(false);
            var wins = await RaceAsync(mixed ? 2 : 8, i => AdvanceAsync(mixed && i == 0 ? 105 : 101)).ConfigureAwait(false);
            return (mixed ? wins is 1 or 2 : wins == 1) && (await ReadAsync().ConfigureAwait(false))?.LastStep == (mixed ? 105 : 101);
        }
        private async Task InitializeAsync()
        {
            await SeedAsync(user, 1).ConfigureAwait(false);
            await SeedAsync(other, 1).ConfigureAwait(false);
        }
        private async Task<bool> HasAsync(string subject, params string[] hashes) => (await store.GetRecoveryHashesAsync(subject, ct).ConfigureAwait(false)).Order(StringComparer.Ordinal).SequenceEqual(hashes);
        private Task<bool> SetAsync(ImmutableArray<string> hashes) => store.SetRecoveryHashesAsync(user, hashes, a, ct);
        private Task<bool> BurnAsync(string digest) => store.ConsumeRecoveryHashAsync(user, digest, ct);
        public async Task<bool> NoHashesAsync(bool active)
        {
            if (active) await InitializeAsync().ConfigureAwait(false);
            return await HasAsync(user).ConfigureAwait(false) && !await BurnAsync("h1").ConfigureAwait(false);
        }
        public async Task<bool> ReplaceAsync(bool clear)
        {
            await InitializeAsync().ConfigureAwait(false);
            if (!await SetAsync(["h1", "h2", "h3"]).ConfigureAwait(false) || !await HasAsync(user, "h1", "h2", "h3").ConfigureAwait(false)) return false;
            return clear ? await SetAsync([]).ConfigureAwait(false) && await HasAsync(user).ConfigureAwait(false) : await SetAsync(["h4"]).ConfigureAwait(false) && await HasAsync(user, "h4").ConfigureAwait(false);
        }
        public async Task<bool> IsolationAsync()
        {
            await InitializeAsync().ConfigureAwait(false);
            return await SetAsync(["h1"]).ConfigureAwait(false) && await HasAsync(other).ConfigureAwait(false) && !await store.ConsumeRecoveryHashAsync(other, "h1", ct).ConfigureAwait(false) && await HasAsync(user, "h1").ConfigureAwait(false);
        }
        public async Task<bool> RedeemAsync(bool exists)
        {
            await InitializeAsync().ConfigureAwait(false);
            if (!exists) return await SetAsync(["h1"]).ConfigureAwait(false) && !await BurnAsync("nope").ConfigureAwait(false) && await HasAsync(user, "h1").ConfigureAwait(false);
            return await SetAsync(["h1", "h2"]).ConfigureAwait(false) && await BurnAsync("h1").ConfigureAwait(false) && !await BurnAsync("h1").ConfigureAwait(false) && await HasAsync(user, "h2").ConfigureAwait(false);
        }
        public async Task<bool> RaceRecoveryAsync(bool distinct)
        {
            await InitializeAsync().ConfigureAwait(false);
            if (!await SetAsync(distinct ? ["h1", "h2", "h3"] : ["h1", "h2"]).ConfigureAwait(false)) return false;
            var wins = await RaceAsync(distinct ? 2 : 8, i => BurnAsync(distinct && i == 1 ? "h2" : "h1")).ConfigureAwait(false);
            return wins == (distinct ? 2 : 1) && await HasAsync(user, distinct ? "h3" : "h2").ConfigureAwait(false);
        }
    }
}
