using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class MemoryTokenCases
{
    private sealed record App(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.RefreshToken };
    }
    private sealed record Person(string Id) : IUser;
    private sealed class PausedUsers : IUserService<Person>
    {
        public TaskCompletionSource<Person?> Found { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<Person?> GetAsync(string id, CancellationToken cancellationToken = default) => Found.Task.WaitAsync(cancellationToken);
        public Task<Person?> GetAuthenticatedAsync(string username, string password, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
    private readonly ManualClock clock = new(DateTimeOffset.UnixEpoch);
    private readonly PausedUsers users = new();
    private readonly App client = new("app");
    private readonly Person user = new("sub");
    private readonly MemoryAuthorizationCodeService<App, Person> codes;
    private readonly MemoryDeviceAuthorizationService<App, Person> devices;
    private readonly MemoryTokenStore<App, Person> store;
    private readonly MemoryClientService<App, Person> clients;

    public MemoryTokenCases()
    {
        clients = new(users);
        clients.Register(client);
        codes = new(clients, users, clock);
        devices = new(clients, users, clock);
        store = new(clients, users, clock, codes, devices);
    }

    private RefreshToken<App, Person> Pair(string id) => new(new(new("access-" + id), client, user), new("refresh-" + id)) { FamilyId = "f" };

    [Fact]
    public async Task IndependentHandlesPublishOnlyOneGenerationAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var original = await store.SaveRefreshTokenAsync(Pair("original"), ct);
        var device = await devices.SaveAsync(new(new("d"), new("u"), clock.GetUtcNow().AddMinutes(1), client, TimeSpan.Zero) { User = user }, ct);
        var code = await codes.SaveAsync(new(new("c"), clock.GetUtcNow().AddMinutes(1), client, user), ct);
        int rotations = 0, authorizations = 0, approvals = 0;
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        var issuance = new IssuedToken<App, Person>.Access(new(new("cancelled"), client, user));
        await Assert.ThrowsAsync<OperationCanceledException>(() => store.ExchangeDeviceCodeAsync("d", device, issuance, cancelled.Token));
        await Parallel.ForEachAsync(Enumerable.Range(0, 8), new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, async (i, token) =>
        {
            var handle = store.OpenHandle();
            var next = Pair(i.ToString(System.Globalization.CultureInfo.InvariantCulture));
            if (await handle.RotateAsync(original, next, token).ConfigureAwait(false) != null) Interlocked.Increment(ref rotations);
            var access = new IssuedToken<App, Person>.Access(new(new($"c-{i}"), client, user));
            if (await handle.ExchangeCodeAsync("c", code, access, token).ConfigureAwait(false) is CodeExchangeOutcome<App, Person>.Exchanged) Interlocked.Increment(ref authorizations);
            var deviceAccess = new IssuedToken<App, Person>.Access(new(new($"d-{i}"), client, user));
            if (await handle.ExchangeDeviceCodeAsync("d", device, deviceAccess, token).ConfigureAwait(false) is CodeExchangeOutcome<App, Person>.Exchanged) Interlocked.Increment(ref approvals);
        });
        Assert.Equal(1, rotations);
        Assert.Equal(1, authorizations);
        Assert.Equal(1, approvals);
    }

    [Fact]
    public async Task RevocationDuringAccountReloadAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var other = store.OpenHandle();
        await store.SaveRefreshTokenAsync(Pair("a"), ct);
        var access = other.GetTokenAsync("access-a", ct);
        var refresh = other.GetRefreshTokenAsync("refresh-a", ct);
        Assert.False(access.IsCompleted);
        Assert.False(refresh.IsCompleted);
        Assert.True(await store.RevokeByUserAsync(user.Id, ct));
        users.Found.SetResult(user);
        Assert.Null(await access.WaitAsync(ct));
        Assert.Null(await refresh.WaitAsync(ct));
        Assert.Null(await store.GetTokenAsync(Secret.Placeholder, ct));
        Assert.False(await store.RevokeAsync("", TokenTypeHint.AccessToken, ct));
        Assert.Null(await store.GetRefreshTokenAsync("", ct));
        await store.SaveRefreshTokenAsync(Pair("b"), ct);
        Assert.NotNull(await other.GetRevokedRefreshTokenAsync("refresh-b", ct));
        Assert.Null(await other.GetTokenAsync("access-b", ct));
    }

    [Fact]
    public async Task FailedRotationDoesNotPublishPartialIndexesAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        users.Found.SetResult(user);
        var first = await store.SaveRefreshTokenAsync(Pair("first"), ct);
        var other = store.OpenHandle();
        var duplicate = new RefreshToken<App, Person>(new(new("unused"), client, user), first.Credential) { FamilyId = "f" };
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.RotateAsync(first, duplicate, ct));
        Assert.NotNull(await other.GetRefreshTokenAsync("refresh-first", ct));
        Assert.Null(await other.GetRevokedRefreshTokenAsync("refresh-first", ct));
        Assert.Null(await other.GetTokenAsync("unused", ct));
        Assert.True(await other.HasLiveRefreshTokenAsync("f", ct));
        var second = Pair("second");
        Assert.Same(second, await store.RotateAsync(first, second, ct));
        Assert.Null(await other.RotateAsync(first, Pair("late"), ct));
        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.False(await other.IsWithinReplayGraceAsync(first, TimeSpan.FromSeconds(1), ct));
        Assert.True(await store.RevokeFamilyAsync("f", ct));
        Assert.False(await other.RevokeAsync("refresh-second", TokenTypeHint.RefreshToken, ct));
    }

    [Fact]
    public async Task FailedInsertLeavesBothCodeServicesClaimableAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        users.Found.SetResult(user);
        var expiry = clock.GetUtcNow().AddMinutes(1);
        var code = await codes.SaveAsync(new(new("code"), expiry, client, user), ct);
        var device = await devices.SaveAsync(new(new("device"), new("user"), expiry, client, TimeSpan.Zero) { User = user }, ct);
        var missing = new MemoryTokenStore<App, Person>(clients, users, clock);
        var duplicate = new IssuedToken<App, Person>.Access(await store.SaveAsync(new(new("existing"), client), ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => missing.ExchangeCodeAsync("code", code, duplicate, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => missing.ExchangeDeviceCodeAsync("device", device, duplicate, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.ExchangeCodeAsync("code", code, duplicate, ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.ExchangeDeviceCodeAsync("device", device, duplicate, ct));
        var next = new IssuedToken<App, Person>.WithRefresh(Pair("claim"));
        var access = new IssuedToken<App, Person>.Access(new(new("device-token"), client, user));
        Assert.IsType<CodeExchangeOutcome<App, Person>.Exchanged>(await store.ExchangeCodeAsync("code", code, next, ct));
        Assert.IsType<CodeExchangeOutcome<App, Person>.Claimed>(await store.ExchangeCodeAsync("code", code, next, ct));
        Assert.IsType<CodeExchangeOutcome<App, Person>.Exchanged>(await store.ExchangeDeviceCodeAsync("device", device, access, ct));
        Assert.IsType<CodeExchangeOutcome<App, Person>.Claimed>(await store.ExchangeDeviceCodeAsync("device", device, access, ct));
        Assert.False(await store.RevokeCodeAsync("code", client, "wrong", ct));
        Assert.True(await store.RevokeCodeAsync("code", client, null, ct));
        Assert.True(await store.RevokeAsync("device-token", TokenTypeHint.AccessToken, ct));
    }

    [Fact]
    public async Task DigestIndexRejectsInvalidInputsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        await Assert.ThrowsAsync<ArgumentException>(() => store.SaveAsync(new(new(""), client), ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => store.SaveAsync(new(new("orphan"), client) { ExchangedFrom = "missing" }, ct));
        await store.SaveAsync(new(new("parent"), client) { Code = new("grant") }, ct);
        string digest = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData("parent"u8));
        await store.SaveRefreshTokenAsync(new(new(new("child"), client) { ExchangedFrom = digest }, new("child-refresh")), ct);
        Assert.NotNull(await store.GetTokenAsync("child", ct));
        Assert.True(await store.RevokeCodeAsync("grant", null, null, ct));
        Assert.Null(await store.GetTokenAsync("child", ct));
        Assert.False(await store.RevokeAsync("child", TokenTypeHint.AccessToken, ct));
        Assert.NotNull(await store.GetRevokedRefreshTokenAsync("child-refresh", ct));
    }

    [Fact]
    public async Task ReplayObserverFailureDoesNotReplaceRotationResult()
    {
        var ct = TestContext.Current.CancellationToken;
        users.Found.SetResult(user);
        var observed = false;
        var server = new AuthorizationServer<App, Person>(new()
        {
            Clock = clock,
            RefreshToken = new() { ReplayGrace = TimeSpan.FromSeconds(3), ResourceIndicators = true },
            Services = new()
            {
                Tokens = store,
                Clients = clients,
                Policy = new DefaultTokenPolicy<App, Person>(clock),
                Generator = new OpaqueTokenGenerator<App, Person>(),
                OnTokenReuseAsync = (evt, _) =>
                {
                    observed = evt.FamilyRevoked && evt.FamilyId == "f" && evt.User == user && evt.Client == client;
                    throw new InvalidOperationException();
                }
            }
        });
        await store.SaveRefreshTokenAsync(Pair("initial"), ct);
        async Task<System.Net.HttpStatusCode> RotateAsync()
        {
            using var post = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/token"))
            {
                Content = new FormUrlEncodedContent(new Dictionary<string, string> { { "grant_type", "refresh_token" }, { "client_id", "app" }, { "refresh_token", "refresh-initial" } })
            };
            using var response = await server.HandleTokenRequestAsync(post, ct).ConfigureAwait(false);
            return response.StatusCode;
        }
        Assert.Equal(System.Net.HttpStatusCode.OK, await RotateAsync());
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, await RotateAsync());
        Assert.False(observed);
        clock.Advance(TimeSpan.FromSeconds(4));
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, await RotateAsync());
        Assert.True(observed);
    }
}
