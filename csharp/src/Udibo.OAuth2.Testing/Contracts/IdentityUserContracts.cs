using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Transaction stages at which the fixture must simulate a reset failure.</summary>
/// <example><code>
/// static bool InjectFailure(ResetStep step) =&gt; step == ResetStep.Sessions;
/// </code></example>
public enum ResetStep
{
    /// <summary>Updating the native credential.</summary>
    Credential,
    /// <summary>Removing the imported credential.</summary>
    Legacy,
    /// <summary>Revoking active sessions.</summary>
    Sessions
}

/// <summary>Account creation data with its expected lookup keys.</summary>
/// <param name="Profile">Fields accepted by the store.</param>
/// <param name="Identifier">Login identifier.</param>
/// <param name="Email">Email address.</param>
/// <example><code>
/// static string Address(IdentityUserProfile profile) =&gt; profile.Email;
/// </code></example>
public sealed record IdentityUserProfile(JsonObject Profile, string Identifier, string Email);

/// <summary>Isolated store and administrative operations for the account contract suite.</summary>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;IIdentityUserFixture&lt;IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in IdentityUserContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public interface IIdentityUserFixture<TUser> : IAsyncDisposable where TUser : class, IUser
{
    /// <summary>Account store under test.</summary>
    IIdentityUserStore<TUser> Store { get; }
    /// <summary>Account id guaranteed absent.</summary>
    string UnknownUserId { get; }
    /// <summary>Build a fresh profile with stable keys for the sequence.</summary>
    IdentityUserProfile MakeProfile(int sequence);
    /// <summary>Remove the native credential.</summary>
    Task RemoveCredentialAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Assign an unverified address.</summary>
    Task SetEmailAsync(string userId, string email, CancellationToken cancellationToken = default);
    /// <summary>Inspect the verified flag.</summary>
    Task<bool> IsEmailVerifiedAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Seed an imported record for stores supporting migration.</summary>
    Task SetLegacyCredentialAsync(string userId, Secret hash, CancellationToken cancellationToken = default) => throw new NotSupportedException("Implement this fixture hook to test imported credentials.");
    /// <summary>Create an authenticated session and return its opaque handle.</summary>
    Task<Secret> StartSessionAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Check a session without refreshing it.</summary>
    Task<bool> IsSessionLiveAsync(Secret handle, CancellationToken cancellationToken = default);
    /// <summary>Make the next reset throw when it reaches the specified step.</summary>
    Task FailNextResetAsync(ResetStep phase, CancellationToken cancellationToken = default);
}

/// <summary>Shared account, credential, session and import contracts.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;IIdentityUserFixture&lt;IUser&gt;&gt;&gt; create) =&gt;
///     IdentityUserContracts.Cases(create);
/// </code></example>
public static class IdentityUserContracts
{
    /// <summary>Create a fresh fixture per case. Only stores implementing ILegacyCredentialStore run the two import cases.</summary>
    public static IReadOnlyList<ContractCase> Cases<TUser>(Func<CancellationToken, Task<IIdentityUserFixture<TUser>>> create, bool legacyCredentials = false) where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario<TUser>, Task<bool>> check, bool resetFailures = false, bool needsLegacy = false) => needsLegacy && !legacyCredentials ?
            new(tag, rule, "The fixture does not support imported credentials.") : new(tag, rule, async ct =>
        {
            foreach (var stage in resetFailures ? Enum.GetValues<ResetStep>() : [ResetStep.Credential])
            {
                if (stage == ResetStep.Legacy && !legacyCredentials) continue;
                var fixture = await create(ct).ConfigureAwait(false);
                await using (fixture.ConfigureAwait(false))
                {
                    if (legacyCredentials && fixture.Store is not ILegacyCredentialStore) throw new InvalidOperationException("Expected ILegacyCredentialStore.");
                    if (!await check(new Scenario<TUser>(fixture, legacyCredentials, stage, ct)).ConfigureAwait(false)) throw new InvalidOperationException(rule);
                }
            }
        });
        ContractCase[] cases = [
            Case("[contract:identity-user-store/returns-undefined-unknown-lookup-keys]",
                "Returns undefined for unknown lookup keys and credentials",
                s=>s.MissingAsync()),
            Case("[contract:identity-user-store/creates-distinct-users-resolves-each]",
                "Creates distinct users and resolves each profile's lookup keys",
                s=>s.ProfilesAsync()),
            Case("[contract:identity-user-store/replaces-every-credential-field-without]",
                "Replaces every credential field without changing another user",
                s=>s.FieldsAsync()),
            Case("[contract:identity-user-store/compares-credential-values-including-every]",
                "Compares credential values, including every parameter and absent params",
                s=>s.CompareAsync()),
            Case("[contract:identity-user-store/upgrades-absent-credential-only-once]",
                "Upgrades an absent credential only once",
                s=>s.AbsentAsync()),
            Case("[contract:identity-user-store/allows-exactly-concurrent-replacement-same]",
                "Allows exactly one concurrent replacement of the same credential",
                s=>s.RaceAsync()),
            Case("[contract:identity-user-store/resets-credential-revokes-every-session]",
                "Resets the credential and revokes every session of the user, and only that user",
                s=>s.ResetAsync(false)),
            Case("[contract:identity-user-store/changes-nothing-reset-fails-step]",
                "Changes nothing when the reset fails at any step",
                s=>s.ResetAsync(true),resetFailures:true),
            Case("[contract:identity-user-store/verifies-only-issued-email-idempotent]",
                "Verifies only the issued-for email and is idempotent",
                s=>s.EmailAsync()),
            Case("[contract:identity-user-store/upgrades-imported-credential-only-imported]",
                "Upgrades an imported credential only while its imported hash stands",
                s=>s.UpgradeAsync(),needsLegacy:true),
            Case("[contract:identity-user-store/clears-selected-imported-credential-idempotent]",
                "Clears the selected imported credential and is idempotent",
                s=>s.ClearAsync(),needsLegacy:true)
        ];
        return Array.AsReadOnly(cases);
    }

    private sealed class Scenario<TUser>(IIdentityUserFixture<TUser> f, bool imports, ResetStep step, CancellationToken ct) where TUser : class, IUser
    {
        private IIdentityUserStore<TUser> Store => f.Store;
        private ILegacyCredentialStore Legacy => (ILegacyCredentialStore)Store;
        private static PasswordCredential Original => Value();
        private static PasswordCredential Replacement => Value('3', '4', 700000);
        private static PasswordCredential Value(char hash = '1', char salt = '2', int? cost = 600000, string algorithm = "pbkdf2-sha256") => new()
        {
            Hash = new Secret(new string(hash, 64)),
            Salt = new string(salt, 32),
            Parameters = cost is null ? null : new(algorithm, cost.Value)
        };
        private Task<TUser> CreateAsync(int index = 1) => Store.CreateAsync(f.MakeProfile(index).Profile, Original, ct);
        private async Task<bool> HasAsync(string id, PasswordCredential value) =>
            await Store.GetCredentialAsync(id, ct).ConfigureAwait(false) is { } found && found.Hash.Matches(value.Hash) && found.Salt == value.Salt && found.Parameters == value.Parameters;
        internal async Task<bool> MissingAsync() => await Store.FindByIdentifierAsync("missing@example.invalid", ct).ConfigureAwait(false) is null &&
            await Store.FindByEmailAsync("missing@example.invalid", ct).ConfigureAwait(false) is null && await Store.GetCredentialAsync(f.UnknownUserId, ct).ConfigureAwait(false) is null;
        internal async Task<bool> ProfilesAsync()
        {
            var first = await CreateAsync().ConfigureAwait(false);
            var second = await CreateAsync(2).ConfigureAwait(false);
            if (first.Id == second.Id) return false;
            int index = 0;
            foreach (var user in new[] { first, second })
            {
                var profile = f.MakeProfile(++index);
                if (string.IsNullOrEmpty(user.Id) || (await Store.FindByIdentifierAsync(profile.Identifier, ct).ConfigureAwait(false))?.Id != user.Id ||
                   (await Store.FindByEmailAsync(profile.Email, ct).ConfigureAwait(false))?.Id != user.Id ||
                   await Store.EmailOfAsync(user, ct).ConfigureAwait(false) != profile.Email || !await HasAsync(user.Id, Original).ConfigureAwait(false)) return false;
            }
            return true;
        }
        internal async Task<bool> FieldsAsync()
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            var other = await CreateAsync(2).ConfigureAwait(false);
            await Store.SetCredentialAsync(id, Replacement, ct).ConfigureAwait(false);
            if (!await HasAsync(id, Replacement).ConfigureAwait(false) || !await HasAsync(other.Id, Original).ConfigureAwait(false)) return false;
            await Store.SetCredentialAsync(id, Value(cost: null), ct).ConfigureAwait(false);
            return await HasAsync(id, Value(cost: null)).ConfigureAwait(false);
        }
        internal async Task<bool> CompareAsync()
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            foreach (var wrong in new[] { null, Value('3'), Value(salt: '4'), Value(algorithm: "other"), Value(cost: 600001), Value(cost: null) })
                if (await Store.ReplaceCredentialAsync(id, wrong, Replacement, ct).ConfigureAwait(false) || !await HasAsync(id, Original).ConfigureAwait(false)) return false;
            if (!await Store.ReplaceCredentialAsync(id, Original, Replacement, ct).ConfigureAwait(false) || !await HasAsync(id, Replacement).ConfigureAwait(false) ||
                await Store.ReplaceCredentialAsync(id, Original, Original, ct).ConfigureAwait(false) || !await HasAsync(id, Replacement).ConfigureAwait(false)) return false;
            await Store.SetCredentialAsync(id, Value(cost: null), ct).ConfigureAwait(false);
            return await Store.ReplaceCredentialAsync(id, Value(cost: null), Replacement, ct).ConfigureAwait(false);
        }
        internal async Task<bool> AbsentAsync()
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            await f.RemoveCredentialAsync(id, ct).ConfigureAwait(false);
            if (await Store.GetCredentialAsync(id, ct).ConfigureAwait(false) is not null) return false;
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = Enumerable.Range(0, 8).Select(async _ => { await start.Task.ConfigureAwait(false); return await Store.ReplaceCredentialAsync(id, null, Replacement, ct).ConfigureAwait(false); }).ToArray();
            start.SetResult();
            var results = await Task.WhenAll(calls).ConfigureAwait(false);
            return results.Count(x => x) == 1 && await HasAsync(id, Replacement).ConfigureAwait(false);
        }
        internal async Task<bool> RaceAsync()
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            var other = await CreateAsync(2).ConfigureAwait(false);
            var choices = "56789abc".Select(c => Value(c, '4', 700000)).ToArray();
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = choices.Select(async c => { await start.Task.ConfigureAwait(false); return await Store.ReplaceCredentialAsync(id, Original, c, ct).ConfigureAwait(false); }).ToArray();
            start.SetResult();
            var results = await Task.WhenAll(calls).ConfigureAwait(false);
            return results.Count(x => x) == 1 && await HasAsync(id, choices[Array.IndexOf(results, true)]).ConfigureAwait(false) && await HasAsync(other.Id, Original).ConfigureAwait(false);
        }
        internal async Task<bool> ResetAsync(bool fail)
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            var other = await CreateAsync(2).ConfigureAwait(false);
            var imported = new Secret("one");
            if (imports) await f.SetLegacyCredentialAsync(id, imported, ct).ConfigureAwait(false);
            var a = await f.StartSessionAsync(id, ct).ConfigureAwait(false);
            var b = await f.StartSessionAsync(id, ct).ConfigureAwait(false);
            var c = await f.StartSessionAsync(other.Id, ct).ConfigureAwait(false);
            if (a.Matches(b) || !await LiveAsync(true).ConfigureAwait(false)) return false;
            if (!fail)
            {
                return await Store.ResetCredentialAsync(id, Replacement, ct).ConfigureAwait(false) == 2 &&
                    await LiveAsync(false).ConfigureAwait(false) && await HasAsync(id, Replacement).ConfigureAwait(false) &&
                    (!imports || await Legacy.GetLegacyCredentialAsync(id, ct).ConfigureAwait(false) is null) && await Store.ResetCredentialAsync(id, Replacement, ct).ConfigureAwait(false) == 0;
            }
            {
                await f.FailNextResetAsync(step, ct).ConfigureAwait(false);
                try { await Store.ResetCredentialAsync(id, Replacement, ct).ConfigureAwait(false); return false; }
#pragma warning disable CA1031 // The injected backend error type belongs to the fixture.
                catch (Exception) when (!ct.IsCancellationRequested) { }
#pragma warning restore CA1031
                if (!await LiveAsync(true).ConfigureAwait(false) || !await HasAsync(id, Original).ConfigureAwait(false) ||
                    imports && (await Legacy.GetLegacyCredentialAsync(id, ct).ConfigureAwait(false))?.Matches(imported) != true) return false;
            }
            return true;
            async Task<bool> LiveAsync(bool expected) => await f.IsSessionLiveAsync(a, ct).ConfigureAwait(false) == expected &&
                await f.IsSessionLiveAsync(b, ct).ConfigureAwait(false) == expected && await f.IsSessionLiveAsync(c, ct).ConfigureAwait(false) && await HasAsync(other.Id, Original).ConfigureAwait(false);
        }
        internal async Task<bool> EmailAsync()
        {
            var user = await CreateAsync().ConfigureAwait(false);
            var other = await CreateAsync(2).ConfigureAwait(false);
            const string changed = "changed-identity-contract@example.invalid";
            if (await f.IsEmailVerifiedAsync(user.Id, ct).ConfigureAwait(false)) return false;
            await f.SetEmailAsync(user.Id, changed, ct).ConfigureAwait(false);
            await Store.MarkEmailVerifiedAsync(user.Id, f.MakeProfile(1).Email, ct).ConfigureAwait(false);
            if (await f.IsEmailVerifiedAsync(user.Id, ct).ConfigureAwait(false)) return false;
            await Store.MarkEmailVerifiedAsync(user.Id, changed, ct).ConfigureAwait(false);
            await Store.MarkEmailVerifiedAsync(user.Id, changed, ct).ConfigureAwait(false);
            return await f.IsEmailVerifiedAsync(user.Id, ct).ConfigureAwait(false) && !await f.IsEmailVerifiedAsync(other.Id, ct).ConfigureAwait(false);
        }
        internal async Task<bool> UpgradeAsync()
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            await f.RemoveCredentialAsync(id, ct).ConfigureAwait(false);
            var hash = new Secret("one");
            await f.SetLegacyCredentialAsync(id, hash, ct).ConfigureAwait(false);
            if (await Legacy.UpgradeCredentialAsync(id, new Secret("two"), Replacement, ct).ConfigureAwait(false)) return false;
            await Legacy.ClearLegacyCredentialAsync(id, ct).ConfigureAwait(false);
            if (await Legacy.UpgradeCredentialAsync(id, hash, Replacement, ct).ConfigureAwait(false) || await Store.GetCredentialAsync(id, ct).ConfigureAwait(false) != null) return false;
            await f.SetLegacyCredentialAsync(id, hash, ct).ConfigureAwait(false);
            return await Legacy.UpgradeCredentialAsync(id, hash, Replacement, ct).ConfigureAwait(false) && await HasAsync(id, Replacement).ConfigureAwait(false) && await Legacy.GetLegacyCredentialAsync(id, ct).ConfigureAwait(false) is null;
        }
        internal async Task<bool> ClearAsync()
        {
            var id = (await CreateAsync().ConfigureAwait(false)).Id;
            var other = await CreateAsync(2).ConfigureAwait(false);
            if (await Legacy.GetLegacyCredentialAsync(id, ct).ConfigureAwait(false) is not null) return false;
            await f.SetLegacyCredentialAsync(id, new("one"), ct).ConfigureAwait(false);
            await f.SetLegacyCredentialAsync(other.Id, new("two"), ct).ConfigureAwait(false);
            if ((await Legacy.GetLegacyCredentialAsync(id, ct).ConfigureAwait(false))?.MatchesPresented("one") != true) return false;
            await Legacy.ClearLegacyCredentialAsync(id, ct).ConfigureAwait(false);
            await Legacy.ClearLegacyCredentialAsync(id, ct).ConfigureAwait(false);
            return await Legacy.GetLegacyCredentialAsync(id, ct).ConfigureAwait(false) is null &&
               (await Legacy.GetLegacyCredentialAsync(other.Id, ct).ConfigureAwait(false))?.MatchesPresented("two") == true && await HasAsync(id, Original).ConfigureAwait(false);
        }
    }
}
