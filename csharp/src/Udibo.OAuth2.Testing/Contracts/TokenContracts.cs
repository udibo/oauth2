using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>A reader with a seeded token, its expected projections, and credentials it must reject.</summary>
/// <param name="Reader">Reader under test.</param>
/// <param name="Valid">Seeded credential.</param>
/// <param name="ClientId">Expected client identifier.</param>
/// <param name="UserId">Expected user identifier, absent for machine credentials.</param>
/// <param name="Scope">Expected granted scope.</param>
/// <param name="Invalid">At least one unknown token and any other invalid credentials.</param>
/// <param name="ExpiresAt">Expected expiry or null for an unbounded token.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;TokenReaderFixture&lt;IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in TokenContracts.Readers(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record TokenReaderFixture<TClient, TUser>(ITokenReader<TClient, TUser> Reader, Secret Valid, string ClientId, string? UserId, Scope? Scope,
    ImmutableArray<Secret> Invalid, DateTimeOffset? ExpiresAt, Func<Task>? Cleanup = null) where TClient : class, IClient where TUser : class, IUser;

/// <summary>Fresh token store and its registered principals. Both capabilities must share the same backing state.</summary>
/// <param name="Store">Store supporting authorization code replay checks.</param>
/// <param name="Rotation">Refresh operations on that store.</param>
/// <param name="Client">Issuing client.</param>
/// <param name="OtherClient">A different registered client.</param>
/// <param name="User">Resource owner.</param>
/// <param name="OtherUser">A different registered account.</param>
/// <param name="Clock">Clock injected into the store.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;TokenStoreFixture&lt;IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in TokenContracts.Stores(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record TokenStoreFixture<TClient, TUser>(IAuthorizationCodeTokenStore<TClient, TUser> Store, IRefreshTokenStore<TClient, TUser> Rotation,
    TClient Client, TClient OtherClient, TUser User, TUser OtherUser, ManualClock Clock, Func<Task>? Cleanup = null)
    where TClient : class, IClient where TUser : class, IUser;

/// <summary>Basic token storage fixture for delegation and sender binding checks.</summary>
/// <param name="Store">Token persistence under test.</param>
/// <param name="Client">Subject client.</param>
/// <param name="User">Resource owner.</param>
/// <param name="OtherClient">Distinct acting client required only for exchange tests.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;BindingFixture&lt;IClient, IUser&gt;&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in TokenContracts.SenderBindings(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record BindingFixture<TClient, TUser>(ITokenStore<TClient, TUser> Store, TClient Client, TUser User, TClient? OtherClient = null, Func<Task>? Cleanup = null)
    where TClient : class, IClient where TUser : class, IUser;

/// <summary>Shared token reader and persistence contracts. An implementation ignoring client or verifier checks fails closed here.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;TokenReaderFixture&lt;IClient, IUser&gt;&gt;&gt; create) =&gt;
///     TokenContracts.Readers(create);
/// </code></example>
public static class TokenContracts
{
    private static void Check([DoesNotReturnIf(false)] bool condition)
    {
        if (!condition) throw new InvalidOperationException("Token contract failed.");
    }

    /// <summary>Checks a fresh reader against each projection and refusal rule.</summary>
    public static IReadOnlyList<ContractCase> Readers<TClient, TUser>(Func<CancellationToken, Task<TokenReaderFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<TokenReaderFixture<TClient, TUser>, Token<TClient, TUser>, bool>? verify) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try
            {
                if (verify == null)
                {
                    Check(!f.Invalid.IsDefaultOrEmpty);
                    foreach (var secret in f.Invalid) Check(await f.Reader.GetTokenAsync(secret.Expose(), ct).ConfigureAwait(false) == null);
                    return;
                }
                var token = await f.Reader.GetTokenAsync(f.Valid.Expose(), ct).ConfigureAwait(false);
                Check(token != null && verify(f, token));
            }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:token-reader/echoes-back-access-token-was]",
                "Echoes back the access token it was given",
                (f,t)=>t.AccessToken.Matches(f.Valid)),
            Case("[contract:token-reader/projects-client-token-was-issued]",
                "Projects the client the token was issued to",
                (f,t)=>t.Client.Id==f.ClientId),
            Case("[contract:token-reader/projects-user-token-was-issued]",
                "Projects the user the token was issued for",
                (f,t)=>t.User?.Id==f.UserId),
            Case("[contract:token-reader/exposes-granted-scope]",
                "Exposes the granted scope",
                (f,t)=>t.Scope?.ToString()==f.Scope?.ToString()),
            Case("[contract:token-reader/exposes-expiry-date-token-carries]",
                "Exposes an expiry as a Date when the token carries one",
                (f,t)=>t.AccessTokenExpiresAt?.ToUnixTimeMilliseconds()==f.ExpiresAt?.ToUnixTimeMilliseconds()),
            Case("[contract:token-reader/resolves-undefined-tokens-cannot-validate]",
                "Resolves undefined for tokens it cannot validate",
                null)
        ]);
    }

    /// <summary>Exercises live and revoked records, rotation, code replay and independent user families.</summary>
    public static IReadOnlyList<ContractCase> Stores<TClient, TUser>(Func<CancellationToken, Task<TokenStoreFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario<TClient, TUser>, Task> run) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try
            {
                Check(f.Client.Id != f.OtherClient.Id && f.User.Id != f.OtherUser.Id);
                await run(new Scenario<TClient, TUser>(f, ct)).ConfigureAwait(false);
            }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:token-store/preserves-exact-resource-through-save]",
                "Preserves the exact resource through save and lookup with or without a user",
                s=>s.ResourceAsync()),
            Case("[contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save]",
                "resource-bound refresh tokens: preserves the exact resource through save, getToken and getRefreshToken",
                s=>s.PairAsync(true)),
            Case("[contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor]",
                "resource-bound refresh tokens: preserves the exact resource on a rotation's successor and on the rotated-out record",
                s=>s.PairAsync(true,true)),
            Case("[contract:token-store/save-gettoken/round-trips-access-only-token]",
                "save + getToken: round-trips an access-only token",
                s=>s.AccessAsync(false)),
            Case("[contract:token-store/save-gettoken/returns-undefined-unknown-access-token]",
                "save + getToken: returns undefined for an unknown access token",
                s=>s.MissingAsync(false,false)),
            Case("[contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token]",
                "save + getToken: finds nothing for the placeholder a secret prints, with a token saved",
                s=>s.MissingAsync(false,true)),
            Case("[contract:token-store/tokens-no-user/round-trips-token-no-user]",
                "tokens with no user: round-trips a token with no user",
                s=>s.AccessAsync(true)),
            Case("[contract:token-store/tokens-no-user/revokes-token-no-user]",
                "tokens with no user: revokes a token with no user",
                s=>s.AccessAsync(true,true)),
            Case("[contract:token-store/save-getrefreshtoken/round-trips-refresh-token]",
                "save + getRefreshToken: round-trips a refresh token",
                s=>s.PairAsync()),
            Case("[contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token]",
                "save + getRefreshToken: returns undefined for an unknown refresh token",
                s=>s.MissingAsync(true,false)),
            Case("[contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token]",
                "save + getRefreshToken: finds nothing for the placeholder a secret prints, with a refresh token saved",
                s=>s.MissingAsync(true,true)),
            Case("[contract:token-store/revoke/revokes-access-token-string]",
                "revoke: revokes by access token value",
                s=>s.RevokeAsync(false)),
            Case("[contract:token-store/revoke/revokes-refresh-token-string-hint]",
                "revoke: revokes by refresh token value when tokenType is 'refresh_token'",
                s=>s.RevokeAsync(true)),
            Case("[contract:token-store/revoke/returns-false-unknown-token-string]",
                "revoke: returns false for an unknown token value",
                s=>s.UnknownAsync()),
            Case("[contract:token-store/revoke/answers-true-only-call-removed]",
                "revoke: answers true only for the call that removed a live token",
                s=>s.RevokeAsync(false,true)),
            Case("[contract:token-store/revoke/claims-saved-refresh-token-exactly]",
                "revoke: claims a saved refresh token for exactly one of several concurrent callers",
                s=>s.RaceAsync()),
            Case("[contract:token-store/revokebyuser/revokes-every-access-refresh-token]",
                "revokeByUser: revokes every access and refresh token issued to the user and no one else's",
                s=>s.UserAsync(false)),
            Case("[contract:token-store/revokebyuser/keeps-users-families-revoked-after]",
                "revokeByUser: keeps the user's families revoked after revokeByUser",
                s=>s.UserAsync(true)),
            Case("[contract:token-store/revokebyuser/answers-false-user-no-tokens]",
                "revokeByUser: answers false for a user with no tokens",
                s=>s.UnknownUserAsync()),
            Case("[contract:token-store/revokecode/revokes-every-token-issued-under]",
                "revokeCode: revokes every token issued under a given authorization code",
                s=>s.CodeAsync(false)),
            Case("[contract:token-store/revokecode/returns-false-no-tokens-were]",
                "revokeCode: returns false when no tokens were issued for the code",
                s=>s.UnknownCodeAsync()),
            Case("[contract:token-store/revokecode/revokes-nothing-client-other-than]",
                "revokeCode: revokes nothing for a client other than the one the code's tokens were issued to",
                s=>s.BindingAsync(Replay.ForeignClient)),
            Case("[contract:token-store/revokecode/revokes-client-codes-tokens-were]",
                "revokeCode: revokes for the client the code's tokens were issued to, after another client was refused",
                s=>s.BindingAsync(Replay.CorrectClient)),
            Case("[contract:token-store/revokecode/revokes-nothing-rotated-family-client]",
                "revokeCode: revokes nothing in a rotated family for a client other than the one the code's tokens were issued to",
                s=>s.BindingAsync(Replay.RotatedClient)),
            new ContractCase("[contract:token-store/revokecode/revokecode-ignores-presenting-client-any]",
                "revokeCode: revokeCode ignores the presenting client — any client that presents a spent code revokes its tokens (revokeCodeChecksClient: false)",
                "C# stores check the presenting client before revoking a replayed code's tokens."),
            Case("[contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than]",
                "revokeCode: revokes nothing for a codeVerifierHash other than the one the code's tokens were saved with",
                s=>s.BindingAsync(Replay.WrongVerifier)),
            Case("[contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were]",
                "revokeCode: revokes for the codeVerifierHash the code's tokens were saved with, after another was refused",
                s=>s.BindingAsync(Replay.CorrectVerifier)),
            Case("[contract:token-store/revokecode/revokes-nothing-another-client-presents]",
                "revokeCode: revokes nothing for another client that presents the codeVerifierHash the code's tokens were saved with",
                s=>s.BindingAsync(Replay.Mixed)),
            Case("[contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens]",
                "revokeCode: revokes nothing for a codeVerifierHash when the code's tokens were saved without one",
                s=>s.BindingAsync(Replay.Missing)),
            Case("[contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none]",
                "revokeCode: revokes a code saved with a codeVerifierHash when none is passed, for a client that authenticated",
                s=>s.BindingAsync(Replay.Authenticated)),
            Case("[contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash]",
                "revokeCode: revokes nothing in a rotated family for a codeVerifierHash other than the one the code's tokens were saved with",
                s=>s.BindingAsync(Replay.RotatedVerifier)),
            new ContractCase("[contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]",
                "revokeCode: revokeCode ignores the presented verifier — a replay that names a public client, with any verifier, revokes its spent code's tokens (revokeCodeChecksVerifier: false)",
                "C# stores bind a replayed code to the verifier that redeemed it."),
            Case("[contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token]",
                "refresh-token rotation family: keeps a rotated-out refresh token findable, with its family",
                s=>s.TombstoneAsync()),
            Case("[contract:token-store/refresh-token-rotation/does-not-report-live-refresh]",
                "refresh-token rotation family: does not report a live refresh token as revoked",
                s=>s.NoTombstoneAsync(true)),
            Case("[contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was]",
                "refresh-token rotation family: returns undefined for a refresh token that was never issued",
                s=>s.NoTombstoneAsync(false)),
            Case("[contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed]",
                "refresh-token rotation family: revokes every live member of a replayed token's family",
                s=>s.FamilyAsync(false)),
            Case("[contract:token-store/refresh-token-rotation/leaves-other-families-untouched]",
                "refresh-token rotation family: leaves other families untouched",
                s=>s.FamilyAsync(true)),
            Case("[contract:token-store/refresh-token-rotation/returns-false-family-has-no]",
                "refresh-token rotation family: returns false when the family has no live tokens",
                s=>s.EmptyFamilyAsync()),
            Case("[contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped]",
                "refresh-token rotation family: rotates in one call: the parent is spent and stamped, the successor live",
                s=>s.RotationAsync(false)),
            Case("[contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no]",
                "refresh-token rotation family: refuses to rotate a refresh token that is no longer live, persisting nothing",
                s=>s.RotationAsync(true)),
            Case("[contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family]",
                "refresh-token rotation family: finds a rotated-out token's family, so revoking it ends the live successor",
                s=>s.EndSuccessorAsync(false)),
            Case("[contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes]",
                "refresh-token rotation family: revokes the rotated successors of a replayed code's tokens, leaving other families live",
                s=>s.CodeAsync(true)),
            Case("[contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked]",
                "refresh-token rotation family: leaves rotatedAt unset on a token revoked other than by rotation",
                s=>s.ExplicitAsync()),
            Case("[contract:token-store/refresh-token-rotation/reports-whether-family-still-has]",
                "refresh-token rotation family: reports whether a family still has a live refresh token",
                s=>s.HasLiveAsync(false)),
            Case("[contract:token-store/refresh-token-rotation/does-not-count-expired-refresh]",
                "refresh-token rotation family: does not count an expired refresh token as live",
                s=>s.HasLiveAsync(true)),
            Case("[contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay]",
                "refresh-token rotation family: returns the tombstone of a token inside its replay grace, so revoking it ends the successor",
                s=>s.EndSuccessorAsync(true)),
            Case("[contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside]",
                "refresh-token rotation family: judges a rotated-out token inside a one-second grace, then outside it once the second has passed",
                s=>s.GraceAsync())
        ]);
    }

    /// <summary>Checks sender binding during access, refresh and revoked lookups.</summary>
    public static IReadOnlyList<ContractCase> SenderBindings<TClient, TUser>(Func<CancellationToken, Task<BindingFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, bool bound) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try { await new BindingScenario<TClient, TUser>(f, ct).BindingKeyAsync(bound).ConfigureAwait(false); }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:dpop-token-storage/keeps-bound-tokens-confirmation-through]","Keeps a bound token's confirmation through every read",true),
            Case("[contract:dpop-token-storage/reads-token-saved-without-confirmation]","Reads a token saved without a confirmation back without one",false)]);
    }

    /// <summary>Checks actor chains and directional, recursive revocation of exchanged tokens.</summary>
    public static IReadOnlyList<ContractCase> Exchanges<TClient, TUser>(Func<CancellationToken, Task<BindingFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<BindingScenario<TClient, TUser>, Task> run) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try
            {
                Check(f.OtherClient != null && f.Client.Id != f.OtherClient.Id);
                await run(new BindingScenario<TClient, TUser>(f, ct)).ConfigureAwait(false);
            }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:token-exchange/round-trips-nested-actor-chain]","Round-trips a nested actor chain and the exchange link",s=>s.ActorAsync(true)),
            Case("[contract:token-exchange/leaves-token-saved-without-actor]","Leaves a token saved without an actor without one",s=>s.ActorAsync(false)),
            Case("[contract:token-exchange/ends-exchanged-tokens-recursively-subject]","Ends exchanged tokens, recursively, when the subject is revoked",s=>s.CascadeAsync(true)),
            Case("[contract:token-exchange/keeps-subject-exchanged-token-revoked]","Keeps the subject when an exchanged token is revoked",s=>s.CascadeAsync(false))]);
    }


    private sealed class BindingScenario<TClient, TUser>(BindingFixture<TClient, TUser> f, CancellationToken ct)
        where TClient : class, IClient where TUser : class, IUser
    {
        private ITokenStore<TClient, TUser> Store => f.Store;
        private static string Id() => Guid.NewGuid().ToString("N");
        private Token<TClient, TUser> NewAccess() => new(new(Id()), f.Client, f.User);
        private Task<Token<TClient, TUser>?> ReadAsync(Token<TClient, TUser> t) => Store.GetTokenAsync(t.AccessToken.Expose(), ct);
        internal async Task BindingKeyAsync(bool bound)
        {
            TokenConfirmation? confirmation = bound ? new("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I") : null;
            var token = new Token<TClient, TUser>(new(Id()), f.Client, f.User) { Confirmation = confirmation };
            var pair = new RefreshToken<TClient, TUser>(token, new(Id()));
            await Store.SaveRefreshTokenAsync(pair, ct).ConfigureAwait(false);
            var access = await ReadAsync(token).ConfigureAwait(false);
            var refresh = await Store.GetRefreshTokenAsync(pair.Credential.Expose(), ct).ConfigureAwait(false);
            Check(access != null && access.Confirmation == confirmation && refresh != null && refresh.Token.Confirmation == confirmation);
            Check(await Store.RevokeAsync(pair.Credential.Expose(), TokenTypeHint.RefreshToken, ct).ConfigureAwait(false));
            var revoked = await Store.GetRevokedRefreshTokenAsync(pair.Credential.Expose(), ct).ConfigureAwait(false);
            Check(revoked != null && revoked.Token.Confirmation == confirmation);
        }
        private static string ParentHash(Secret secret)
        {
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(secret.Expose());
            try { return Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(bytes)); }
            finally { System.Security.Cryptography.CryptographicOperations.ZeroMemory(bytes); }
        }
        private async Task<Token<TClient, TUser>> ChildAsync(Token<TClient, TUser> parent, ActorClaim actor)
        {
            var child = new Token<TClient, TUser>(new(Id()), f.OtherClient!, f.User) { Actor = actor, ExchangedFrom = ParentHash(parent.AccessToken) };
            await Store.SaveAsync(child, ct).ConfigureAwait(false);
            var read = await ReadAsync(child).ConfigureAwait(false);
            Check(read != null && read.Actor == actor && read.ExchangedFrom == child.ExchangedFrom);
            return child;
        }
        internal async Task ActorAsync(bool delegated)
        {
            var parent = NewAccess();
            await Store.SaveAsync(parent, ct).ConfigureAwait(false);
            if (delegated) await ChildAsync(parent, new(f.OtherClient!.Id, f.OtherClient.Id, new("earlier", "earlier-client"))).ConfigureAwait(false);
            else
            {
                var read = await ReadAsync(parent).ConfigureAwait(false);
                Check(read != null && read.Actor == null && read.ExchangedFrom == null);
            }
        }
        internal async Task CascadeAsync(bool source)
        {
            var parent = NewAccess();
            await Store.SaveAsync(parent, ct).ConfigureAwait(false);
            var actor = new ActorClaim(f.OtherClient!.Id, f.OtherClient.Id);
            var child = await ChildAsync(parent, actor).ConfigureAwait(false);
            var second = await ChildAsync(child, actor).ConfigureAwait(false);
            var third = await ChildAsync(second, actor).ConfigureAwait(false);
            Check(await Store.RevokeAsync((source ? parent : child).AccessToken.Expose(), TokenTypeHint.AccessToken, ct).ConfigureAwait(false));
            foreach (var link in new[] { child, second, third }) Check(await ReadAsync(link).ConfigureAwait(false) == null);
            var result = await ReadAsync(parent).ConfigureAwait(false);
            Check(source ? result == null : result != null && result.AccessToken.Matches(parent.AccessToken));
        }

    }
    private enum Replay { ForeignClient, CorrectClient, RotatedClient, WrongVerifier, CorrectVerifier, Mixed, Missing, Authenticated, RotatedVerifier }
    private sealed class Scenario<TClient, TUser>(TokenStoreFixture<TClient, TUser> f, CancellationToken ct)
        where TClient : class, IClient where TUser : class, IUser
    {
        private IAuthorizationCodeTokenStore<TClient, TUser> Store => f.Store;
        private IRefreshTokenStore<TClient, TUser> Rotation => f.Rotation;
        private const string Resource = "https://api.example.com/orders/%2F?Case=A";
        private static string Id() => Guid.NewGuid().ToString("N");
        private readonly string family = Id();
        private readonly Secret code = new(Id());
        private static readonly string Verifier = new('a', 64);
        private static readonly string Wrong = new('b', 64);
        private Token<TClient, TUser> NewAccess(bool machine = false, TUser? user = null, Secret? grant = null, string? verifier = null, string? resource = null) =>
            new(new(Id()), f.Client, machine ? null : user ?? f.User) { Code = grant, CodeVerifierHash = verifier, Scope = Scope.Parse("read"), Resource = resource, AccessTokenExpiresAt = f.Clock.GetUtcNow().AddMinutes(5) };
        private RefreshToken<TClient, TUser> NewPair(string? group = null, TUser? user = null, Secret? grant = null, string? verifier = null, string? resource = null, bool expired = false) =>
            new(NewAccess(user: user, grant: grant, verifier: verifier, resource: resource), new(Id())) { FamilyId = group ?? family, FamilyCreatedAt = f.Clock.GetUtcNow(), RefreshTokenExpiresAt = f.Clock.GetUtcNow().AddHours(expired ? -1 : 1) };
        private Task<RefreshToken<TClient, TUser>> SaveAsync(RefreshToken<TClient, TUser> pair) => Store.SaveRefreshTokenAsync(pair, ct);
        private Task<Token<TClient, TUser>?> ReadAsync(Token<TClient, TUser> t) => Store.GetTokenAsync(t.AccessToken.Expose(), ct);
        private Task<RefreshToken<TClient, TUser>?> RefreshAsync(RefreshToken<TClient, TUser> p) => Store.GetRefreshTokenAsync(p.Credential.Expose(), ct);
        private Task<RefreshToken<TClient, TUser>?> TombstoneAsync(RefreshToken<TClient, TUser> p) => Store.GetRevokedRefreshTokenAsync(p.Credential.Expose(), ct);
        private async Task LiveAsync(RefreshToken<TClient, TUser> pair, bool live)
        {
            Check((await ReadAsync(pair.Token).ConfigureAwait(false) != null) == live);
            Check((await RefreshAsync(pair).ConfigureAwait(false) != null) == live);
        }
        private async Task<RefreshToken<TClient, TUser>> RotateAsync(RefreshToken<TClient, TUser> pair)
        {
            var next = NewPair(pair.FamilyId, resource: pair.Token.Resource);
            var saved = await Rotation.RotateAsync(pair, next, ct).ConfigureAwait(false);
            Check(saved != null && saved.Credential.Matches(next.Credential) && saved.Token.Resource == pair.Token.Resource);
            return next;
        }
        internal async Task ResourceAsync()
        {
            foreach (bool machine in new[] { true, false })
            {
                var t = NewAccess(machine, resource: Resource);
                Check((await Store.SaveAsync(t, ct).ConfigureAwait(false)).Resource == Resource);
                Check((await ReadAsync(t).ConfigureAwait(false))?.Resource == Resource);
            }
        }
        internal async Task PairAsync(bool bound = false, bool rotate = false)
        {
            var t = NewPair(resource: bound ? Resource : null);
            var saved = await SaveAsync(t).ConfigureAwait(false);
            Check(saved.Credential.Matches(t.Credential) && saved.Token.Resource == t.Token.Resource);
            if (rotate)
            {
                var parent = t;
                t = await RotateAsync(t).ConfigureAwait(false);
                Check((await TombstoneAsync(parent).ConfigureAwait(false))?.Token.Resource == Resource);
            }
            var token = await ReadAsync(t.Token).ConfigureAwait(false);
            var found = await RefreshAsync(t).ConfigureAwait(false);
            Check(token != null && found != null && found.Credential.Matches(t.Credential) && found.Token.Client.Id == f.Client.Id && found.Token.User?.Id == f.User.Id);
            Check(token.Resource == t.Token.Resource && found.Token.Resource == t.Token.Resource && found.Token.Scope == t.Token.Scope && found.RefreshTokenExpiresAt?.ToUnixTimeMilliseconds() == t.RefreshTokenExpiresAt?.ToUnixTimeMilliseconds());
        }
        internal async Task AccessAsync(bool machine, bool revoke = false)
        {
            var t = NewAccess(machine);
            var saved = await Store.SaveAsync(t, ct).ConfigureAwait(false);
            var found = await ReadAsync(t).ConfigureAwait(false);
            Check(found != null && found.AccessToken.Matches(t.AccessToken) && saved.AccessToken.Matches(t.AccessToken));
            Check(found.Client.Id == f.Client.Id && found.User?.Id == t.User?.Id && found.Scope == t.Scope && found.AccessTokenExpiresAt?.ToUnixTimeMilliseconds() == t.AccessTokenExpiresAt?.ToUnixTimeMilliseconds());
            if (revoke)
            {
                Check(await Store.RevokeAsync(t.AccessToken.Expose(), TokenTypeHint.AccessToken, ct).ConfigureAwait(false));
                Check(await ReadAsync(t).ConfigureAwait(false) == null);
            }
        }
        internal async Task MissingAsync(bool refresh, bool placeholder)
        {
            if (placeholder) await SaveAsync(NewPair()).ConfigureAwait(false);
            string key = placeholder ? Secret.Placeholder : Id();
            if (refresh) Check(await Store.GetRefreshTokenAsync(key, ct).ConfigureAwait(false) == null);
            else Check(await Store.GetTokenAsync(key, ct).ConfigureAwait(false) == null);
        }
        internal async Task RevokeAsync(bool refresh, bool twice = false)
        {
            if (twice)
            {
                var token = NewAccess();
                Task<bool> RevokeOneAsync() => Store.RevokeAsync(token.AccessToken.Expose(), TokenTypeHint.AccessToken, ct);
                Check(!await RevokeOneAsync().ConfigureAwait(false));
                await Store.SaveAsync(token, ct).ConfigureAwait(false);
                Check(await RevokeOneAsync().ConfigureAwait(false));
                Check(!await RevokeOneAsync().ConfigureAwait(false));
                return;
            }
            var p = await SaveAsync(NewPair()).ConfigureAwait(false);
            Task<bool> RemoveAsync() => refresh ? Store.RevokeAsync(p.Credential.Expose(), TokenTypeHint.RefreshToken, ct) : Store.RevokeAsync(p.Token.AccessToken.Expose(), TokenTypeHint.AccessToken, ct);
            Check(await RemoveAsync().ConfigureAwait(false));
            await LiveAsync(p, false).ConfigureAwait(false);
        }
        internal async Task UnknownAsync() => Check(!await Store.RevokeAsync(Id(), TokenTypeHint.AccessToken, ct).ConfigureAwait(false));
        internal async Task RaceAsync()
        {
            var pair = await SaveAsync(NewPair()).ConfigureAwait(false);
            int winners = 0;
            await Parallel.ForEachAsync(Enumerable.Range(0, 8), new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (_, token) =>
            {
                if (await Store.RevokeAsync(pair.Credential.Expose(), TokenTypeHint.RefreshToken, token).ConfigureAwait(false)) Interlocked.Increment(ref winners);
            }).ConfigureAwait(false);
            Check(winners == 1);
            await LiveAsync(pair, false).ConfigureAwait(false);
        }
        internal async Task UserAsync(bool late)
        {
            var owned = await SaveAsync(NewPair()).ConfigureAwait(false);
            var another = await SaveAsync(NewPair(Id())).ConfigureAwait(false);
            var other = await SaveAsync(NewPair(Id(), f.OtherUser)).ConfigureAwait(false);
            var access = await Store.SaveAsync(NewAccess(), ct).ConfigureAwait(false);
            var machine = await Store.SaveAsync(NewAccess(true), ct).ConfigureAwait(false);
            Check(await Store.RevokeByUserAsync(f.User.Id, ct).ConfigureAwait(false));
            await LiveAsync(owned, false).ConfigureAwait(false);
            await LiveAsync(another, false).ConfigureAwait(false);
            await LiveAsync(other, true).ConfigureAwait(false);
            Check(await ReadAsync(access).ConfigureAwait(false) == null && await ReadAsync(machine).ConfigureAwait(false) != null);
            if (late)
            {
                await RefuseAsync(owned).ConfigureAwait(false);
                var after = NewPair();
                await SaveAsync(after).ConfigureAwait(false);
                await LiveAsync(after, false).ConfigureAwait(false);
                Check(await TombstoneAsync(after).ConfigureAwait(false) != null);
            }
        }
        internal async Task UnknownUserAsync() => Check(!await Store.RevokeByUserAsync(f.User.Id, ct).ConfigureAwait(false));
        private Task<bool> ReplayAsync(TClient? client = null, string? verifier = null) => Store.RevokeCodeAsync(code.Expose(), client, verifier, ct);
        internal async Task UnknownCodeAsync() => Check(!await ReplayAsync().ConfigureAwait(false));
        internal async Task CodeAsync(bool rotate)
        {
            var single = rotate ? null : await Store.SaveAsync(NewAccess(grant: code), ct).ConfigureAwait(false);
            var first = await SaveAsync(NewPair(grant: code)).ConfigureAwait(false);
            var second = await SaveAsync(NewPair(Id(), grant: code)).ConfigureAwait(false);
            var other = await SaveAsync(NewPair(Id(), grant: new(Id()))).ConfigureAwait(false);
            if (rotate)
            {
                first = await RotateAsync(first).ConfigureAwait(false);
                first = await RotateAsync(first).ConfigureAwait(false);
                second = await RotateAsync(second).ConfigureAwait(false);
            }
            await LiveAsync(first, true).ConfigureAwait(false);
            Check(await ReplayAsync(rotate ? f.Client : null).ConfigureAwait(false));
            if (single != null) Check(await ReadAsync(single).ConfigureAwait(false) == null);
            Check(!await Rotation.HasLiveRefreshTokenAsync(family, ct).ConfigureAwait(false));
            await LiveAsync(first, false).ConfigureAwait(false);
            await LiveAsync(second, false).ConfigureAwait(false);
            await LiveAsync(other, true).ConfigureAwait(false);
        }
        internal async Task BindingAsync(Replay mode)
        {
            bool byClient = mode is Replay.ForeignClient or Replay.CorrectClient or Replay.RotatedClient;
            var verifier = byClient || mode == Replay.Missing ? null : Verifier;
            var single = await Store.SaveAsync(NewAccess(grant: code, verifier: verifier), ct).ConfigureAwait(false);
            var pair = await SaveAsync(NewPair(grant: code, verifier: byClient || mode == Replay.Missing ? null : Verifier)).ConfigureAwait(false);
            if (mode is Replay.RotatedClient or Replay.RotatedVerifier) pair = await RotateAsync(pair).ConfigureAwait(false);
            if (mode != Replay.Authenticated)
            {
                var client = byClient || mode == Replay.Mixed ? f.OtherClient : f.Client;
                var proof = byClient ? null : mode == Replay.Mixed ? Verifier : Wrong;
                Check(!await ReplayAsync(client, proof).ConfigureAwait(false));
                Check(await ReadAsync(single).ConfigureAwait(false) != null);
                await LiveAsync(pair, true).ConfigureAwait(false);
            }
            if (mode is Replay.CorrectClient or Replay.CorrectVerifier or Replay.Authenticated)
            {
                Check(await ReplayAsync(f.Client, mode == Replay.CorrectVerifier ? Verifier : null).ConfigureAwait(false));
                Check(await ReadAsync(single).ConfigureAwait(false) == null);
                await LiveAsync(pair, false).ConfigureAwait(false);
            }
        }
        internal async Task TombstoneAsync()
        {
            var parent = await SaveAsync(NewPair()).ConfigureAwait(false);
            await RotateAsync(parent).ConfigureAwait(false);
            var old = await TombstoneAsync(parent).ConfigureAwait(false);
            Check(old != null && old.FamilyId == family && old.Credential.Matches(parent.Credential) && old.Token.User?.Id == f.User.Id);
        }
        internal async Task NoTombstoneAsync(bool live)
        {
            var pair = NewPair();
            if (live) await SaveAsync(pair).ConfigureAwait(false);
            Check(await TombstoneAsync(pair).ConfigureAwait(false) == null);
        }
        internal async Task FamilyAsync(bool separate)
        {
            var a = await SaveAsync(NewPair()).ConfigureAwait(false);
            var b = await SaveAsync(NewPair()).ConfigureAwait(false);
            var other = separate ? await SaveAsync(NewPair(Id())).ConfigureAwait(false) : null;
            Check(await Store.RevokeFamilyAsync(family, ct).ConfigureAwait(false));
            await LiveAsync(a, false).ConfigureAwait(false);
            await LiveAsync(b, false).ConfigureAwait(false);
            if (other != null) await LiveAsync(other, true).ConfigureAwait(false);
        }
        internal async Task EmptyFamilyAsync() => Check(!await Store.RevokeFamilyAsync(family, ct).ConfigureAwait(false));
        private async Task RefuseAsync(RefreshToken<TClient, TUser> p)
        {
            var extra = NewPair(p.FamilyId);
            Check(await Rotation.RotateAsync(p, extra, ct).ConfigureAwait(false) == null);
            await LiveAsync(extra, false).ConfigureAwait(false);
            Check(await TombstoneAsync(extra).ConfigureAwait(false) == null);
        }
        internal async Task RotationAsync(bool retry)
        {
            var parent = await SaveAsync(NewPair()).ConfigureAwait(false);
            var next = await RotateAsync(parent).ConfigureAwait(false);
            await LiveAsync(parent, false).ConfigureAwait(false);
            Check((await TombstoneAsync(parent).ConfigureAwait(false))?.RotatedAt?.ToUnixTimeMilliseconds() == f.Clock.GetUtcNow().ToUnixTimeMilliseconds());
            if (retry)
            {
                await RefuseAsync(parent).ConfigureAwait(false);
                var revoked = await SaveAsync(NewPair(Id())).ConfigureAwait(false);
                Check(await Store.RevokeAsync(revoked.Credential.Expose(), TokenTypeHint.RefreshToken, ct).ConfigureAwait(false));
                await RefuseAsync(revoked).ConfigureAwait(false);
            }
            await LiveAsync(next, true).ConfigureAwait(false);
        }
        internal async Task EndSuccessorAsync(bool grace)
        {
            var parent = await SaveAsync(NewPair()).ConfigureAwait(false);
            var next = await RotateAsync(parent).ConfigureAwait(false);
            var old = await TombstoneAsync(parent).ConfigureAwait(false);
            var other = await SaveAsync(NewPair(Id())).ConfigureAwait(false);
            Check(old?.FamilyId == family && old.Token.Client.Id == f.Client.Id && old.RotatedAt != null);
            if (grace) Check(await Rotation.IsWithinReplayGraceAsync(old, TimeSpan.FromSeconds(1), ct).ConfigureAwait(false));
            Check(await Store.RevokeFamilyAsync(old.FamilyId, ct).ConfigureAwait(false));
            await LiveAsync(next, false).ConfigureAwait(false);
            await LiveAsync(other, true).ConfigureAwait(false);
        }
        internal async Task ExplicitAsync()
        {
            var p = await SaveAsync(NewPair()).ConfigureAwait(false);
            Check(await Store.RevokeAsync(p.Credential.Expose(), TokenTypeHint.RefreshToken, ct).ConfigureAwait(false));
            var old = await TombstoneAsync(p).ConfigureAwait(false);
            Check(old != null && old.RotatedAt == null);
        }
        internal async Task HasLiveAsync(bool expired)
        {
            var other = Id();
            Check(!await Rotation.HasLiveRefreshTokenAsync(family, ct).ConfigureAwait(false));
            await SaveAsync(NewPair(other)).ConfigureAwait(false);
            await SaveAsync(NewPair(expired: expired)).ConfigureAwait(false);
            Check(await Rotation.HasLiveRefreshTokenAsync(family, ct).ConfigureAwait(false) != expired);
            await Store.RevokeFamilyAsync(family, ct).ConfigureAwait(false);
            Check(await Rotation.HasLiveRefreshTokenAsync(other, ct).ConfigureAwait(false));
            Check(!await Rotation.HasLiveRefreshTokenAsync(family, ct).ConfigureAwait(false));
        }
        internal async Task GraceAsync()
        {
            var parent = await SaveAsync(NewPair()).ConfigureAwait(false);
            await RotateAsync(parent).ConfigureAwait(false);
            var old = await TombstoneAsync(parent).ConfigureAwait(false);
            Check(old != null);
            var grace = TimeSpan.FromSeconds(1);
            Check(await Rotation.IsWithinReplayGraceAsync(old, grace, ct).ConfigureAwait(false));
            f.Clock.Advance(TimeSpan.FromMilliseconds(1001));
            Check(!await Rotation.IsWithinReplayGraceAsync(old, grace, ct).ConfigureAwait(false));
            Check(await Rotation.IsWithinReplayGraceAsync(old, TimeSpan.FromHours(1), ct).ConfigureAwait(false));
        }
    }
}
