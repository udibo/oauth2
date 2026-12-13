using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Fresh storage for one email code contract.</summary>
/// <param name="Store">Storage under test.</param>
/// <param name="Clock">Time provider used by the service.</param>
/// <param name="Cleanup">Optional teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;OtpFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in OtpContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record OtpFixture(IOtpStore Store, TimeProvider Clock, Func<Task>? Cleanup = null);

/// <summary>Reusable email code contracts for single and multiple active records.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;OtpFixture&gt;&gt; create) =&gt;
///     OtpContracts.Cases(create);
/// </code></example>
public static class OtpContracts
{
    /// <summary>Set oneActiveCode when insertion atomically replaces the previous code for a pair.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<OtpFixture>> create, bool oneActiveCode = false)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task<bool>> body) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try { if (!await body(new(f.Store, f.Clock, ct)).ConfigureAwait(false)) throw new InvalidOperationException(rule); }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:otp-store/create-findactive/returns-null-pair-has-no]",
                "create / findActive: returns null when the pair has no code",
                s=>s.EmptyAsync()),
            Case("[contract:otp-store/create-findactive/round-trips-every-field-created]",
                "create / findActive: round-trips every field of a created record",
                s=>s.RoundAsync(0)),
            Case("[contract:otp-store/create-findactive/returns-most-recently-created-active]",
                "create / findActive: returns the most recently created active record",
                s=>s.OrderAsync(false,false)),
            .. (oneActiveCode ? new[]{Case("[contract:otp-store/create-findactive/replaces-pairs-active-code]",
                "create / findActive: replaces the pair's active code (oneActiveCode)",
                s=>s.OrderAsync(false,true))} : Array.Empty<ContractCase>()),
            .. (oneActiveCode ? new[]{Case("[contract:otp-store/create-findactive/store-keeping-code-per-pair]",
                "create / findActive: a store keeping one code per pair returns the code created last, whatever its createdAt — there is no other code to order it against (oneActiveCode: true)",
                s=>s.OrderAsync(true,true))} : Array.Empty<ContractCase>()),
            .. (!oneActiveCode ? new[]{Case("[contract:otp-store/create-findactive/returns-greatest-createdat-not-last]",
                "create / findActive: returns the greatest createdAt, not the last inserted",
                s=>s.OrderAsync(true,false))} : Array.Empty<ContractCase>()),
            Case("[contract:otp-store/create-findactive/returns-expired-record-rather-than]",
                "create / findActive: returns an expired record rather than hiding it",
                s=>s.RoundAsync(-600)),
            Case("[contract:otp-store/create-findactive/scopes-lookups-email-purpose]",
                "create / findActive: scopes lookups by email and by purpose",
                s=>s.ScopeAsync(0)),
            Case("[contract:otp-store/consume/claims-active-code-exactly-n]",
                "consume: claims an active code for exactly one of several concurrent consumers",
                s=>s.RaceAsync(false)),
            Case("[contract:otp-store/consume/takes-record-out-active-set]",
                "consume: takes the record out of the active set",
                s=>s.TakeAsync(false)),
            Case("[contract:otp-store/consume/retires-every-older-active-code]",
                "consume: retires every older active code for the pair",
                s=>s.TakeAsync(true)),
            .. (!oneActiveCode ? new[]{Case("[contract:otp-store/consume/leaves-code-newer-than-claimed]",
                "consume: leaves a code newer than the claimed one active",
                s=>s.PreserveAsync(false))} : Array.Empty<ContractCase>()),
            .. (!oneActiveCode ? new[]{Case("[contract:otp-store/consume/retires-nothing-claim-fails]",
                "consume: retires nothing when the claim fails",
                s=>s.FailedAsync())} : Array.Empty<ContractCase>()),
            .. (oneActiveCode ? new[]{Case("[contract:otp-store/consume/store-keeping-code-per-pair]",
                "consume: a store keeping one code per pair has no newer or older code beside the claimed one — a re-send replaces the code a sign-in is verifying, so that sign-in reports invalid and the user enters the new code (oneActiveCode: true)",
                s=>s.PreserveAsync(true))} : Array.Empty<ContractCase>()),
            Case("[contract:otp-store/consume/leaves-other-emails-other-purposes]",
                "consume: leaves other emails and other purposes active",
                s=>s.ScopeAsync(1)),
            Case("[contract:otp-store/consume/no-op-unknown-id]",
                "consume: is a no-op for an unknown id",
                s=>s.UnknownAsync(0)),
            .. (!oneActiveCode ? new[]{Case("[contract:otp-store/invalidatebyid/deactivates-only-named-record]",
                "invalidateById: deactivates only the named record",
                s=>s.RemoveAsync(true,false))} : Array.Empty<ContractCase>()),
            .. (oneActiveCode ? new[]{Case("[contract:otp-store/invalidatebyid/store-keeping-code-per-pair]",
                "invalidateById: a store keeping one code per pair has no older code to keep — when overlapping requests each send a code and the later send fails, discarding it leaves no code the user can enter (oneActiveCode: true)",
                s=>s.RemoveAsync(true,true))} : Array.Empty<ContractCase>()),
            Case("[contract:otp-store/invalidatebyid/leaves-newer-code-active]",
                "invalidateById: leaves a newer code active",
                s=>s.RemoveAsync(false,false)),
            Case("[contract:otp-store/invalidatebyid/no-op-unknown-id]",
                "invalidateById: is a no-op for an unknown id",
                s=>s.UnknownAsync(1)),
            Case("[contract:otp-store/invalidate/deactivates-every-active-code-pair]",
                "invalidate: deactivates every active code for the pair",
                s=>s.ClearAsync()),
            Case("[contract:otp-store/invalidate/leaves-other-emails-other-purposes]",
                "invalidate: leaves other emails and other purposes alone",
                s=>s.ScopeAsync(2)),
            Case("[contract:otp-store/invalidate/no-op-pair-has-no]",
                "invalidate: is a no-op when the pair has no active code",
                s=>s.UnknownAsync(2)),
            Case("[contract:otp-store/recordattempt/returns-count-after-increment]",
                "recordAttempt: returns the count after the increment",
                s=>s.CountAsync(false)),
            Case("[contract:otp-store/recordattempt/returns-0-unknown-id]",
                "recordAttempt: returns 0 for an unknown id",
                s=>s.MissingAsync()),
            Case("[contract:otp-store/recordattempt/counts-each-record-separately]",
                "recordAttempt: counts each record separately",
                s=>s.CountAsync(true)),
            Case("[contract:otp-store/recordattempt/gives-every-concurrent-guess-own]",
                "recordAttempt: gives every concurrent guess its own count",
                s=>s.RaceAsync(true)),
            Case("[contract:otp-store/emailotpservice-over-store/leaves-no-older-code-redeemable]",
                "EmailOtpService over the store: leaves no older code redeemable after a successful verify",
                s=>s.VerifyAsync())
        ]);
    }
    private sealed class Scenario(IOtpStore store, TimeProvider clock, CancellationToken ct)
    {
        private readonly DateTimeOffset instant = DateTimeOffset.FromUnixTimeMilliseconds(clock.GetUtcNow().ToUnixTimeMilliseconds());
        private const string Email = "code@example.com", Other = "other@example.com";
        private static TokenPurpose Purpose => TokenPurpose.SignIn;
        private static string Id() => Guid.NewGuid().ToString("D");
        private Task<OtpRecord?> FindAsync() => store.FindActiveAsync(Email, Purpose, ct);
        private async Task<OtpRecord> AddAsync(int seconds = 0, string email = Email, TokenPurpose? purpose = null, int budget = 3)
        {
            var now = instant.AddSeconds(seconds);
            var row = new OtpRecord { Id = Id(), Email = email, Purpose = purpose ?? Purpose, CodeHash = new Secret(Id()), Attempts = 0, MaxAttempts = budget, CreatedAt = now, ExpiresAt = now.AddMinutes(5) };
            await store.CreateAsync(row, ct).ConfigureAwait(false);
            return row;
        }
        public async Task<bool> EmptyAsync() => await FindAsync().ConfigureAwait(false) == null;
        public async Task<bool> RoundAsync(int offset)
        {
            var row = await AddAsync(offset).ConfigureAwait(false);
            var found = await FindAsync().ConfigureAwait(false);
            return found != null && found.CodeHash.Matches(row.CodeHash) && (found with { CodeHash = row.CodeHash }) == row;
        }
        public async Task<bool> OrderAsync(bool reverse, bool single)
        {
            var first = await AddAsync(reverse ? 0 : -1).ConfigureAwait(false);
            var second = await AddAsync(reverse ? -1 : 0).ConfigureAwait(false);
            return (await FindAsync().ConfigureAwait(false))?.Id == (reverse && !single ? first : second).Id && (!single || !await store.ConsumeAsync(first.Id, ct).ConfigureAwait(false));
        }
        public async Task<bool> ScopeAsync(int mode)
        {
            if (mode == 0)
            {
                await AddAsync().ConfigureAwait(false);
                return await store.FindActiveAsync(Other, Purpose, ct).ConfigureAwait(false) == null && await store.FindActiveAsync(Email, TokenPurpose.PasswordReset, ct).ConfigureAwait(false) == null;
            }
            OtpRecord[] others = [
                await AddAsync(-1,Other).ConfigureAwait(false),
                await AddAsync(1,"third@example.com").ConfigureAwait(false),
                await AddAsync(-1,purpose:TokenPurpose.PasswordReset).ConfigureAwait(false),
                await AddAsync(1,purpose:new TokenPurpose("another")).ConfigureAwait(false)];
            var row = await AddAsync().ConfigureAwait(false);
            if (mode == 1) { if (!await store.ConsumeAsync(row.Id, ct).ConfigureAwait(false)) return false; }
            else await store.InvalidateAsync(Email, Purpose, ct).ConfigureAwait(false);
            foreach (var item in others) if ((await store.FindActiveAsync(item.Email, item.Purpose, ct).ConfigureAwait(false))?.Id != item.Id) return false;
            return await EmptyAsync().ConfigureAwait(false);
        }
        public async Task<bool> RaceAsync(bool guesses)
        {
            var row = await AddAsync(budget: 5).ConfigureAwait(false);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var tasks = Enumerable.Range(0, guesses ? 5 : 8).Select(async _ =>
            {
                await start.Task.ConfigureAwait(false);
                return guesses ? await store.RecordAttemptAsync(row.Id, ct).ConfigureAwait(false) : await store.ConsumeAsync(row.Id, ct).ConfigureAwait(false) ? 1 : 0;
            }).ToArray();
            start.SetResult();
            var results = await Task.WhenAll(tasks).ConfigureAwait(false);
            return guesses ? results.Order().SequenceEqual(Enumerable.Range(1, 5)) : results.Sum() == 1;
        }
        public async Task<bool> TakeAsync(bool pair)
        {
            var first = await AddAsync(-1).ConfigureAwait(false);
            var oldest = pair ? await AddAsync(-2).ConfigureAwait(false) : first;
            var chosen = pair ? await AddAsync().ConfigureAwait(false) : first;
            return await store.ConsumeAsync(chosen.Id, ct).ConfigureAwait(false) && await EmptyAsync().ConfigureAwait(false) && !await store.ConsumeAsync(first.Id, ct).ConfigureAwait(false) && !await store.ConsumeAsync(oldest.Id, ct).ConfigureAwait(false) && !await store.ConsumeAsync(chosen.Id, ct).ConfigureAwait(false);
        }
        public async Task<bool> PreserveAsync(bool single)
        {
            var first = await AddAsync(-1).ConfigureAwait(false);
            var latest = await AddAsync().ConfigureAwait(false);
            return await store.ConsumeAsync(first.Id, ct).ConfigureAwait(false) != single && (await FindAsync().ConfigureAwait(false))?.Id == latest.Id;
        }
        public async Task<bool> FailedAsync()
        {
            var old = await AddAsync(-1).ConfigureAwait(false);
            var latest = await AddAsync().ConfigureAwait(false);
            await store.InvalidateByIdAsync(latest.Id, ct).ConfigureAwait(false);
            return !await store.ConsumeAsync(latest.Id, ct).ConfigureAwait(false) && (await FindAsync().ConfigureAwait(false))?.Id == old.Id && await store.ConsumeAsync(old.Id, ct).ConfigureAwait(false);
        }
        public async Task<bool> UnknownAsync(int mode)
        {
            var row = await AddAsync().ConfigureAwait(false);
            if (mode == 0 && await store.ConsumeAsync(Id(), ct).ConfigureAwait(false)) return false;
            if (mode == 1) await store.InvalidateByIdAsync(Id(), ct).ConfigureAwait(false);
            if (mode == 2) await store.InvalidateAsync(Other, Purpose, ct).ConfigureAwait(false);
            return (await FindAsync().ConfigureAwait(false))?.Id == row.Id;
        }
        public async Task<bool> RemoveAsync(bool latest, bool single)
        {
            var a = await AddAsync(-1).ConfigureAwait(false);
            var b = await AddAsync().ConfigureAwait(false);
            var chosen = latest ? b : a;
            await store.InvalidateByIdAsync(chosen.Id, ct).ConfigureAwait(false);
            return (await FindAsync().ConfigureAwait(false))?.Id == (single ? null : latest ? a.Id : b.Id) && !await store.ConsumeAsync(chosen.Id, ct).ConfigureAwait(false);
        }
        public async Task<bool> ClearAsync()
        {
            var a = await AddAsync(-1).ConfigureAwait(false);
            var b = await AddAsync().ConfigureAwait(false);
            await store.InvalidateAsync(Email, Purpose, ct).ConfigureAwait(false);
            return await EmptyAsync().ConfigureAwait(false) && !await store.ConsumeAsync(a.Id, ct).ConfigureAwait(false) && !await store.ConsumeAsync(b.Id, ct).ConfigureAwait(false);
        }
        public async Task<bool> CountAsync(bool separate)
        {
            var row = await AddAsync().ConfigureAwait(false);
            if (await store.RecordAttemptAsync(row.Id, ct).ConfigureAwait(false) != 1) return false;
            if (separate && await store.RecordAttemptAsync((await AddAsync(email: Other).ConfigureAwait(false)).Id, ct).ConfigureAwait(false) != 1) return false;
            return await store.RecordAttemptAsync(row.Id, ct).ConfigureAwait(false) == 2 && await store.RecordAttemptAsync(row.Id, ct).ConfigureAwait(false) == 3 && (await FindAsync().ConfigureAwait(false))?.Attempts == 3;
        }
        public async Task<bool> MissingAsync() => await store.RecordAttemptAsync(Id(), ct).ConfigureAwait(false) == 0;
        public async Task<bool> VerifyAsync()
        {
            var send = new EmailOtpService(new Overlap(store), clock);
            var codes = new Dictionary<string, Secret>(StringComparer.Ordinal);
            for (int i = 0; i < 2; i++) await send.RequestAsync(Email, Purpose, (code, row, _) => { codes.Add(row.Id, code); return Task.CompletedTask; }, ct).ConfigureAwait(false);
            var latest = await FindAsync().ConfigureAwait(false);
            var check = new EmailOtpService(store, clock);
            return latest != null && codes.Remove(latest.Id, out var code) && await check.VerifyAsync(Email, Purpose, code, ct).ConfigureAwait(false) == VerifyOtpResult.Success && await check.VerifyAsync(Email, Purpose, codes.Single().Value, ct).ConfigureAwait(false) == VerifyOtpResult.Invalid;
        }
    }
    private sealed class Overlap(IOtpStore store) : IOtpStore
    {
        public Task CreateAsync(OtpRecord record, CancellationToken cancellationToken = default) => store.CreateAsync(record, cancellationToken);
        public Task<OtpRecord?> FindActiveAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default) => store.FindActiveAsync(email, purpose, cancellationToken);
        public Task<int> RecordAttemptAsync(string id, CancellationToken cancellationToken = default) => store.RecordAttemptAsync(id, cancellationToken);
        public Task<bool> ConsumeAsync(string id, CancellationToken cancellationToken = default) => store.ConsumeAsync(id, cancellationToken);
        public Task InvalidateByIdAsync(string id, CancellationToken cancellationToken = default) => store.InvalidateByIdAsync(id, cancellationToken);
        public Task InvalidateAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
