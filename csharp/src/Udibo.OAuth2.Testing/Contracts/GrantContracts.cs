using System.Net;
using System.Text.Json;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Token endpoint replay and contention cases using the real authorization server.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;ClaimBarrier, CancellationToken, Task&lt;ExchangeFixture&lt;IClient, IUser, IAuthorizationCodeService&lt;IClient, IUser&gt;, IAuthorizationCodeTokenStore&lt;IClient, IUser&gt;&gt;&gt;&gt; create) =&gt;
///     GrantContracts.Codes(create);
/// </code></example>
public static class GrantContracts
{
    /// <summary>Use a registered public client supporting authorization_code, a registered user and a code store instrumented at the claim.</summary>
    public static IReadOnlyList<ContractCase> Codes<TClient, TUser>(Func<ClaimBarrier, CancellationToken, Task<ExchangeFixture<TClient, TUser, IAuthorizationCodeService<TClient, TUser>, IAuthorizationCodeTokenStore<TClient, TUser>>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, bool overlap) => new(tag, rule, async ct =>
        {
            var barrier = new ClaimBarrier();
            var f = await create(barrier, ct).ConfigureAwait(false);
            await using var lifetime = f.Primary.ConfigureAwait(false);
            var scenario = new Scenario<TClient, TUser>(f.Client, f.User, f.Clock, f.Primary.Store, ct);
            await scenario.CodeAsync(f.Primary.Service, barrier, overlap).ConfigureAwait(false);
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:code-exchange/revokes-exchanged-token-codes-own]",
                "Revokes the exchanged token when the code's own client replays it through the grant", false),
            Case("[contract:code-exchange/leaves-no-live-token-code]",
                "Leaves no live token when the code is replayed through the grant while its exchange is in flight", true),
        ]);
    }

    /// <summary>Use a registered public client supporting refresh_token and a rotation store that calls BeforeRotationAsync on entry and AfterClaimAsync inside the transaction.</summary>
    public static IReadOnlyList<ContractCase> Rotations<TClient, TUser>(Func<ClaimBarrier, CancellationToken, Task<RotationFixture<TClient, TUser>>> create)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, bool held) => new(tag, rule, async ct =>
        {
            var barrier = new ClaimBarrier();
            var f = await create(barrier, ct).ConfigureAwait(false);
            try
            {
                var scenario = new Scenario<TClient, TUser>(f.Client, f.User, f.Clock, f.Rotation, ct);
                await scenario.RotateAsync(barrier, held).ConfigureAwait(false);
            }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:token-rotation/answers-refresh-loses-claim-concurrent]",
                "Answers a refresh that loses the claim to a concurrent one with invalid_grant, keeping the winner's successor", false),
            Case("[contract:token-rotation/answers-replay-arrives-rotation-held]",
                "Answers a replay that arrives while a rotation is held after its claim with invalid_grant, without revoking the family", true),
        ]);
    }

    private sealed record Result(Secret Access, Secret? Refresh);
    private static void Check(bool ok)
    {
        if (!ok) throw new InvalidOperationException("The grant did not enforce the store contract.");
    }

    private sealed class Scenario<TClient, TUser>(TClient client, TUser user, TimeProvider clock, ITokenStore<TClient, TUser> store, CancellationToken ct)
        : ITokenGenerator<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
    {
        private int codeEvents, reuseEvents;
        private readonly System.Collections.Concurrent.ConcurrentBag<Secret> refreshes = [];
        private readonly OpaqueTokenGenerator<TClient, TUser> generator = new();
        private readonly System.Collections.Concurrent.ConcurrentBag<Secret> issued = [];

        public async Task<Secret> GenerateAccessTokenAsync(AccessTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default)
        {
            var token = await generator.GenerateAccessTokenAsync(request, cancellationToken).ConfigureAwait(false);
            issued.Add(token);
            return token;
        }
        public async Task<Secret> GenerateRefreshTokenAsync(RefreshTokenRequest<TClient, TUser> request, CancellationToken cancellationToken = default)
        {
            var token = await generator.GenerateRefreshTokenAsync(request, cancellationToken).ConfigureAwait(false);
            refreshes.Add(token);
            return token;
        }

        private AuthorizationServer<TClient, TUser> Server(IAuthorizationCodeService<TClient, TUser>? codes)
        {
            var clients = new MemoryClientService<TClient, TUser>(new MemoryUserService<TUser>());
            clients.Register(client);
            return new(new()
            {
                Clock = clock,
                AuthorizationCode = codes == null ? null : new() { AllowRefreshToken = false },
                RefreshToken = codes == null ? new() : null,
                Services = new()
                {
                    Clients = clients,
                    Tokens = store,
                    Codes = codes,
                    Generator = this,
                    Policy = new DefaultTokenPolicy<TClient, TUser>(clock),
                    OnCodeReuseAsync = (_, _, _) => { Interlocked.Increment(ref codeEvents); return Task.CompletedTask; },
                    OnTokenReuseAsync = (_, _) => { Interlocked.Increment(ref reuseEvents); return Task.CompletedTask; }
                }
            });
        }

        private async Task<Result?> SendAsync(AuthorizationServer<TClient, TUser> server, Secret credential, Secret? verifier = null)
        {
            var fields = new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["client_id"] = client.Id,
                ["grant_type"] = verifier is null ? "refresh_token" : "authorization_code",
                [verifier is null ? "refresh_token" : "code"] = credential.Expose()
            };
            if (verifier is not null) fields.Add("code_verifier", verifier.Expose());
            using var request = new HttpRequestMessage(HttpMethod.Post, "https://issuer.example/token") { Content = new FormUrlEncodedContent(fields) };
            using var response = await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(false);
            var json = JsonElement.Parse(await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false));
            if (response.StatusCode == HttpStatusCode.OK)
                return new(new(json.GetProperty("access_token").GetString()!), json.TryGetProperty("refresh_token", out var refresh) ? new(refresh.GetString()!) : null);
            Check(response.StatusCode == HttpStatusCode.BadRequest && json.GetProperty("error").GetString() == "invalid_grant");
            return null;
        }

        internal async Task CodeAsync(IAuthorizationCodeService<TClient, TUser> codes, ClaimBarrier barrier, bool overlap)
        {
            var server = Server(codes);
            var verifier = Pkce.GenerateVerifier();
            var code = await codes.GenerateCodeAsync(client, user, null, ct).ConfigureAwait(false);
            await codes.SaveAsync(new(code, clock.GetUtcNow().AddMinutes(5), client, user) { Challenge = Pkce.Challenge(verifier), ChallengeMethod = "S256" }, ct).ConfigureAwait(false);
            Task<Result?> RedeemAsync() => SendAsync(server, code, verifier);
            Result?[] answers = overlap ? await barrier.RaceAsync(RedeemAsync, RedeemAsync, false, ct).ConfigureAwait(false)
                : [await RedeemAsync().ConfigureAwait(false), await RedeemAsync().ConfigureAwait(false)];
            Check(answers[0] != null && answers[1] == null && codeEvents == 1);
            Check(issued.Any(t => t.Matches(answers[0]!.Access)));
            foreach (var token in issued) Check(await store.GetTokenAsync(token.Expose(), ct).ConfigureAwait(false) == null);
        }

        internal async Task RotateAsync(ClaimBarrier barrier, bool held)
        {
            var server = Server(null);
            var now = clock.GetUtcNow();
            var parent = await store.SaveRefreshTokenAsync(new(new(Pkce.GenerateVerifier(), client, user) { AccessTokenExpiresAt = now.AddMinutes(5) }, Pkce.GenerateVerifier())
            { FamilyId = Guid.NewGuid().ToString("N"), FamilyCreatedAt = now, RefreshTokenExpiresAt = now.AddHours(1) }, ct).ConfigureAwait(false);
            Task<Result?> SubmitAsync() => SendAsync(server, parent.Credential);
            barrier.BeforeRotation = !held;
            var answers = await barrier.RaceAsync(SubmitAsync, SubmitAsync, !held, ct).ConfigureAwait(false);
            var winner = answers[held ? 0 : 1];
            Check(winner?.Refresh is not null && answers[held ? 1 : 0] == null && reuseEvents == 0);
            var saved = await store.GetRefreshTokenAsync(winner!.Refresh!.Expose(), ct).ConfigureAwait(false);
            Check(saved?.FamilyId == parent.FamilyId && saved!.Credential.Matches(winner.Refresh));
            Check(await store.GetRefreshTokenAsync(parent.Credential.Expose(), ct).ConfigureAwait(false) == null);
            Check(issued.Any(t => t.Matches(winner.Access)) && refreshes.Any(t => t.Matches(winner.Refresh)));
            foreach (var token in refreshes) Check((await store.GetRefreshTokenAsync(token.Expose(), ct).ConfigureAwait(false) != null) == token.Matches(winner.Refresh));
            foreach (var token in issued) Check((await store.GetTokenAsync(token.Expose(), ct).ConfigureAwait(false) != null) == token.Matches(winner.Access));
        }
    }
}
