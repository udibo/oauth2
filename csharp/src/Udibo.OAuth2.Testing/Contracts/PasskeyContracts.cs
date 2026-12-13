using System.Collections.Immutable;
using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Fresh store with test subjects and a clock shared with the backend.</summary>
/// <param name="Store">Store under test.</param>
/// <param name="Clock">Backend clock.</param>
/// <param name="Subject">Primary subject.</param>
/// <param name="OtherSubject">Other subject.</param>
/// <param name="Cleanup">Optional teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;PasskeyFixture&lt;IPasskeyStore&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in PasskeyContracts.Credentials(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record PasskeyFixture<T>(T Store, TimeProvider Clock, string Subject = "user-1", string OtherSubject = "user-2", Func<Task>? Cleanup = null);

/// <summary>Portable WebAuthn persistence tests.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;PasskeyFixture&lt;IPasskeyStore&gt;&gt;&gt; create) =&gt;
///     PasskeyContracts.Credentials(create);
/// </code></example>
public static class PasskeyContracts
{
    private static ContractCase Check<T>(Func<CancellationToken, Task<PasskeyFixture<T>>> create, string tag, string rule, Func<PasskeyFixture<T>, CancellationToken, Task<bool>> run) => new(tag, rule, async ct =>
    {
        var f = await create(ct).ConfigureAwait(false);
        try { if (f.Store is IPasskeyStore && f.Subject == f.OtherSubject || !await run(f, ct).ConfigureAwait(false)) throw new InvalidOperationException(rule); }
        finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
    });
    /// <summary>Test global uniqueness, account isolation and conditional updates.</summary>
    public static IReadOnlyList<ContractCase> Credentials(Func<CancellationToken, Task<PasskeyFixture<IPasskeyStore>>> create)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<CredentialsCase, Task<bool>> run) => Check(create, tag, rule, (f, ct) => run(new(f, ct)));
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:passkey-store/stores-returns-passkey-fields-intact]",
                "Stores and returns a passkey with its fields intact",
                s=>s.RoundTripAsync(false)),
            Case("[contract:passkey-store/stores-post-quantum-sized-public]",
                "Stores a post-quantum (ML-DSA-87) sized public key intact",
                s=>s.RoundTripAsync(true)),
            Case("[contract:passkey-store/lists-users-passkeys-oldest-first]",
                "Lists a user's passkeys oldest first, filtered by RP ID",
                s=>s.ListAsync()),
            Case("[contract:passkey-store/refuses-credential-id-already-registered]",
                "Refuses a credential id that is already registered",
                s=>s.DuplicateAsync(false)),
            Case("[contract:passkey-store/treats-credential-id-unique-across]",
                "Treats a credential id as unique across relying parties",
                s=>s.DuplicateAsync(true)),
            Case("[contract:passkey-store/refuses-record-use-removed-passkey]",
                "Refuses to record a use of a removed passkey",
                s=>s.UseAsync(0)),
            Case("[contract:passkey-store/refuses-passkey-over-per-user]",
                "Refuses a passkey over the per-user limit",
                s=>s.CapacityAsync()),
            Case("[contract:passkey-store/holds-per-user-limit-under]",
                "Holds the per-user limit under concurrent registration",
                s=>s.ParallelAddAsync(false)),
            Case("[contract:passkey-store/adds-passkey-same-credential-races]",
                "Adds one passkey when the same credential races itself",
                s=>s.ParallelAddAsync(true)),
            Case("[contract:passkey-store/records-use-only-sign-count]",
                "Records a use only while the sign count still matches",
                s=>s.UseAsync(1)),
            Case("[contract:passkey-store/lets-several-concurrent-uses-same]",
                "Lets one of several concurrent uses with the same counter win",
                s=>s.UseAsync(2)),
            Case("[contract:passkey-store/renames-removes-only-owners-passkey]",
                "Renames and removes only the owner's passkey",
                s=>s.OwnerAsync())
        ]);
    }
    /// <summary>Test atomic challenge consumption.</summary>
    public static IReadOnlyList<ContractCase> Challenges(Func<CancellationToken, Task<PasskeyFixture<IPasskeyChallengeStore>>> create)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<ChallengeCase, Task<bool>> run) => Check(create, tag, rule, (f, ct) => run(new(f, ct)));
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:passkey-challenge-store/returns-stored-challenge-once]",
                "Returns a stored challenge once",
                s=>s.ReadAsync(1)),
            Case("[contract:passkey-challenge-store/returns-undefined-unknown-ceremony]",
                "Returns undefined for an unknown ceremony",
                s=>s.ReadAsync(0)),
            Case("[contract:passkey-challenge-store/hands-challenge-exactly-several-concurrent]",
                "Hands a challenge to exactly one of several concurrent takers",
                s=>s.ReadAsync(2))
        ]);
    }
    private static async Task<T[]> RaceAsync<T>(Func<int, Task<T>> run)
    {
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, 8).Select(async i => { await start.Task.ConfigureAwait(false); return await run(i).ConfigureAwait(false); }).ToArray();
        start.SetResult();
        return await Task.WhenAll(tasks).ConfigureAwait(false);
    }
    private sealed class ChallengeCase(PasskeyFixture<IPasskeyChallengeStore> f, CancellationToken ct)
    {
        public async Task<bool> ReadAsync(int mode)
        {
            var record = new PasskeyChallenge("c2lnbi1tZQ", PasskeyCeremonyKind.Authentication, "example.com", f.Subject, DateTimeOffset.FromUnixTimeMilliseconds(f.Clock.GetUtcNow().ToUnixTimeMilliseconds()).AddMinutes(5));
            if (mode != 0) await f.Store.PutAsync("id", record, ct).ConfigureAwait(false);
            var results = mode == 2 ? await RaceAsync(_ => f.Store.TakeAsync("id", ct)).ConfigureAwait(false) : [await f.Store.TakeAsync("id", ct).ConfigureAwait(false)];
            return results.Count(x => x != null) == (mode == 0 ? 0 : 1) && results.All(x => x == null || x == record) && await f.Store.TakeAsync("id", ct).ConfigureAwait(false) == null;
        }
    }
    private sealed class CredentialsCase(PasskeyFixture<IPasskeyStore> f, CancellationToken ct)
    {
        private readonly Passkey original = new("Y3JlZC1h", f.Subject, "example.com", [1, 2, 3], DateTimeOffset.UnixEpoch.AddDays(20000)) { MultiDevice = true, BackedUp = true, Transports = ["usb", "internal"], Name = "Key", Aaguid = Guid.NewGuid() };
        private Task<PasskeyAddResult> AddAsync(Passkey p, int limit = 25) => f.Store.AddAsync(p, limit, ct);
        private Task<Passkey?> FindAsync() => f.Store.FindAsync(original.CredentialId, ct);
        public async Task<bool> RoundTripAsync(bool large)
        {
            var p = large ? original with { PublicKey = Enumerable.Range(0, 2600).Select(i => (byte)(i % 251)).ToImmutableArray() } : original;
            if (await AddAsync(p).ConfigureAwait(false) != PasskeyAddResult.Added || await FindAsync().ConfigureAwait(false) is not { } item) return false;
            return p.PublicKey.SequenceEqual(item.PublicKey) && p.Transports.SequenceEqual(item.Transports) && p == item with { PublicKey = p.PublicKey, Transports = p.Transports };
        }
        public async Task<bool> ListAsync()
        {
            await AddAsync(original).ConfigureAwait(false);
            await AddAsync(original with { CredentialId = "Y3JlZC1i", RpId = "other.example.com", CreatedAt = original.CreatedAt.AddDays(-1) }).ConfigureAwait(false);
            await AddAsync(original with { CredentialId = "Y3JlZC1j", UserId = f.OtherSubject }).ConfigureAwait(false);
            return (await f.Store.ListAsync(f.Subject, null, ct).ConfigureAwait(false)).Select(p => p.CredentialId).SequenceEqual(["Y3JlZC1i", "Y3JlZC1h"]) &&
                (await f.Store.ListAsync(f.Subject, original.RpId, ct).ConfigureAwait(false)) is [{ CredentialId: "Y3JlZC1h" }];
        }
        public async Task<bool> DuplicateAsync(bool otherRp)
        {
            await AddAsync(original).ConfigureAwait(false);
            return await AddAsync(original with { UserId = f.OtherSubject, RpId = otherRp ? "other.example.com" : original.RpId }).ConfigureAwait(false) == PasskeyAddResult.Duplicate && await FindAsync().ConfigureAwait(false) is { } found && found.UserId == f.Subject && found.RpId == original.RpId;
        }
        public async Task<bool> CapacityAsync()
        {
            await AddAsync(original, 1).ConfigureAwait(false);
            return await AddAsync(original with { CredentialId = "Y3JlZC1i", RpId = "other.example.com" }, 1).ConfigureAwait(false) == PasskeyAddResult.LimitReached &&
            await AddAsync(original with { CredentialId = "Y3JlZC1j", UserId = f.OtherSubject }, 1).ConfigureAwait(false) == PasskeyAddResult.Added;
        }
        public async Task<bool> ParallelAddAsync(bool same)
        {
            var results = await RaceAsync(i => AddAsync(same ? original : original with { CredentialId = System.Buffers.Text.Base64Url.EncodeToString([(byte)i]) }, same ? 25 : 3)).ConfigureAwait(false);
            int expected = same ? 1 : 3;
            return results.Count(r => r == PasskeyAddResult.Added) == expected && results.Count(r => r == (same ? PasskeyAddResult.Duplicate : PasskeyAddResult.LimitReached)) == results.Length - expected &&
                (await f.Store.ListAsync(f.Subject, null, ct).ConfigureAwait(false)).Length == expected;
        }
        public async Task<bool> UseAsync(int mode)
        {
            await AddAsync(original).ConfigureAwait(false);
            var used = original.CreatedAt.AddDays(1);
            Task<bool> RecordAsync(int i) => f.Store.RecordUseAsync(original.CredentialId, new(0, (uint)i, false, used), ct);
            if (mode == 0) return await f.Store.RemoveAsync(f.Subject, original.CredentialId, ct).ConfigureAwait(false) && !await RecordAsync(1).ConfigureAwait(false);
            if (mode == 2) return (await RaceAsync(i => RecordAsync(i + 1)).ConfigureAwait(false)).Count(x => x) == 1;
            return await RecordAsync(5).ConfigureAwait(false) && !await RecordAsync(6).ConfigureAwait(false) && await FindAsync().ConfigureAwait(false) is { SignCount: 5, BackedUp: false } p && p.LastUsedAt == used;
        }
        public async Task<bool> OwnerAsync()
        {
            await AddAsync(original).ConfigureAwait(false);
            string id = original.CredentialId;
            return !await f.Store.RenameAsync(f.OtherSubject, id, "wrong", ct).ConfigureAwait(false) && !await f.Store.RemoveAsync(f.OtherSubject, id, ct).ConfigureAwait(false) &&
                (await FindAsync().ConfigureAwait(false))?.Name == original.Name && await f.Store.RenameAsync(f.Subject, id, "new", ct).ConfigureAwait(false) &&
                (await FindAsync().ConfigureAwait(false))?.Name == "new" && await f.Store.RemoveAsync(f.Subject, id, ct).ConfigureAwait(false) && await FindAsync().ConfigureAwait(false) == null && !await f.Store.RemoveAsync(f.Subject, id, ct).ConfigureAwait(false);
        }
    }
}
