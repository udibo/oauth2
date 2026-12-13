using System.Text;
using System.Text.Json;
using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed partial class AccountCases
{
    private sealed record TestClient(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.RefreshToken, GrantType.AuthorizationCode };
    }
    private sealed record TestUser(string Id, string Username) : IUser;

    internal static IEnumerable<ContractCase> Cases()
    {
        static TokenStoreFixture<TestClient, TestUser> Create()
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var other = new TestClient("second");
            clients.Register(client);
            clients.Register(other);
            var u = new TestUser("u", "pat");
            var v = new TestUser("v", "lee");
            users.Register(u, u.Username, new("pw"));
            users.Register(v, v.Username, new("pw"));
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock);
            return new(store, store.OpenHandle(), client, other, u, v, clock);
        }
        static Task<BindingFixture<TestClient, TestUser>> BindingAsync(CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var f = Create();
            return Task.FromResult(new BindingFixture<TestClient, TestUser>(f.Store, f.Client, f.User, f.OtherClient));
        }
        foreach (var test in ExchangeContracts.HeldDevices<TestClient, TestUser>((barrier, _) =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var user = new TestUser("u", "pat");
            clients.Register(client);
            users.Register(user, user.Username, new("password"));
            var service = new MemoryDeviceAuthorizationService<TestClient, TestUser>(clients, users, clock);
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock, devices: service);
            var wrapped = new LockingStore(store, barrier, devices: service);
            ExchangeHandle<IDeviceAuthorizationService<TestClient, TestUser>, IDeviceCodeTokenStore<TestClient, TestUser>> Open() => new(service.OpenHandle(), wrapped);
            return Task.FromResult(new ExchangeFixture<TestClient, TestUser, IDeviceAuthorizationService<TestClient, TestUser>, IDeviceCodeTokenStore<TestClient, TestUser>>(Open(), ct => Task.FromResult(Open()), client, user, clock));
        })) yield return test;
        foreach (var test in GrantContracts.Codes<TestClient, TestUser>((barrier, _) =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var user = new TestUser("u", "pat");
            clients.Register(client);
            users.Register(user, user.Username, new("password"));
            var service = new MemoryAuthorizationCodeService<TestClient, TestUser>(clients, users, clock);
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock, codes: service);
            var wrapped = new LockingStore(store, barrier, codes: service);
            ExchangeHandle<IAuthorizationCodeService<TestClient, TestUser>, IAuthorizationCodeTokenStore<TestClient, TestUser>> Open() => new(service.OpenHandle(), wrapped);
            return Task.FromResult(new ExchangeFixture<TestClient, TestUser, IAuthorizationCodeService<TestClient, TestUser>, IAuthorizationCodeTokenStore<TestClient, TestUser>>(Open(), ct => Task.FromResult(Open()), client, user, clock));
        })) yield return test;
        foreach (var test in GrantContracts.Rotations<TestClient, TestUser>((barrier, _) =>
        {
            var f = Create();
            var store = (MemoryTokenStore<TestClient, TestUser>)f.Store;
            var wrapped = new LockingStore(store, barrier);
            return Task.FromResult(new RotationFixture<TestClient, TestUser>(wrapped, wrapped, ct => Task.FromResult(new RotationHandle<TestClient, TestUser>(wrapped)), f.Client, f.User, f.Clock));
        })) yield return test;
        foreach (var test in ExchangeContracts.HeldCodes<TestClient, TestUser>((barrier, _) =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var user = new TestUser("u", "pat");
            clients.Register(client);
            users.Register(user, user.Username, new("password"));
            var service = new MemoryAuthorizationCodeService<TestClient, TestUser>(clients, users, clock);
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock, codes: service);
            var wrapped = new LockingStore(store, barrier, codes: service);
            ExchangeHandle<IAuthorizationCodeService<TestClient, TestUser>, IAuthorizationCodeTokenStore<TestClient, TestUser>> Open() => new(service.OpenHandle(), wrapped);
            return Task.FromResult(new ExchangeFixture<TestClient, TestUser, IAuthorizationCodeService<TestClient, TestUser>, IAuthorizationCodeTokenStore<TestClient, TestUser>>(Open(), ct => Task.FromResult(Open()), client, user, clock));
        })) yield return test;
        foreach (var test in RotationContracts.Held<TestClient, TestUser>((barrier, _) =>
        {
            var f = Create();
            var store = (MemoryTokenStore<TestClient, TestUser>)f.Store;
            var wrapped = new LockingStore(store, barrier);
            return Task.FromResult(new RotationFixture<TestClient, TestUser>(wrapped, wrapped, ct => Task.FromResult(new RotationHandle<TestClient, TestUser>(wrapped)), f.Client, f.User, f.Clock));
        })) yield return test;
        foreach (var test in ExchangeContracts.Devices<TestClient, TestUser>(_ =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var user = new TestUser("u", "pat");
            clients.Register(client);
            users.Register(user, user.Username, new("password"));
            var service = new MemoryDeviceAuthorizationService<TestClient, TestUser>(clients, users, clock);
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock, devices: service);
            ExchangeHandle<IDeviceAuthorizationService<TestClient, TestUser>, IDeviceCodeTokenStore<TestClient, TestUser>> Open() => new(service.OpenHandle(), store.OpenHandle());
            return Task.FromResult(new ExchangeFixture<TestClient, TestUser, IDeviceAuthorizationService<TestClient, TestUser>, IDeviceCodeTokenStore<TestClient, TestUser>>(Open(), ct => Task.FromResult(Open()), client, user, clock));
        })) yield return test;
        foreach (var test in ExchangeContracts.Codes<TestClient, TestUser>(_ =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var user = new TestUser("u", "pat");
            clients.Register(client);
            users.Register(user, user.Username, new("password"));
            var service = new MemoryAuthorizationCodeService<TestClient, TestUser>(clients, users, clock);
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock, codes: service);
            ExchangeHandle<IAuthorizationCodeService<TestClient, TestUser>, IAuthorizationCodeTokenStore<TestClient, TestUser>> Open() => new(service.OpenHandle(), store.OpenHandle());
            return Task.FromResult(new ExchangeFixture<TestClient, TestUser, IAuthorizationCodeService<TestClient, TestUser>, IAuthorizationCodeTokenStore<TestClient, TestUser>>(Open(), ct => Task.FromResult(Open()), client, user, clock));
        })) yield return test;
        foreach (var test in RotationContracts.Cases<TestClient, TestUser>(_ =>
        {
            var f = Create();
            var store = (MemoryTokenStore<TestClient, TestUser>)f.Store;
            return Task.FromResult(new RotationFixture<TestClient, TestUser>(store, store.OpenHandle(), ct => Task.FromResult(new RotationHandle<TestClient, TestUser>(store.OpenHandle())), f.Client, f.User, f.Clock));
        })) yield return test;
        foreach (var test in TokenContracts.SenderBindings<TestClient, TestUser>(BindingAsync)) yield return test;
        foreach (var test in TokenContracts.Exchanges<TestClient, TestUser>(BindingAsync)) yield return test;
        foreach (var test in TokenContracts.Stores<TestClient, TestUser>(_ => Task.FromResult(Create()))) yield return test;
        foreach (var test in TokenContracts.Readers<TestClient, TestUser>(async ct =>
        {
            var f = Create();
            var token = new Token<TestClient, TestUser>(new("valid"), f.Client, f.User) { Scope = Scope.Parse("read"), AccessTokenExpiresAt = f.Clock.GetUtcNow().AddMinutes(1) };
            await f.Store.SaveAsync(token, ct).ConfigureAwait(false);
            await f.Store.SaveAsync(new(new("revoked"), f.Client), ct).ConfigureAwait(false);
            await f.Store.RevokeAsync("revoked", TokenTypeHint.AccessToken, ct).ConfigureAwait(false);
            return new(f.Store, token.AccessToken, f.Client.Id, f.User.Id, token.Scope, [new("unknown"), new("revoked")], token.AccessTokenExpiresAt);
        })) yield return test;
        foreach (var test in IssuanceContracts.Policies<TestClient, TestUser>(_ =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            return Task.FromResult(new IssuanceFixture<ITokenPolicy<TestClient, TestUser>, TestClient, TestUser>(new DefaultTokenPolicy<TestClient, TestUser>(clock), new("app"), new("sub", "lee"), Scope.Parse("read"), clock));
        })) yield return test;
        foreach (var test in IssuanceContracts.Generators<TestClient, TestUser>(_ => Task.FromResult(new IssuanceFixture<ITokenGenerator<TestClient, TestUser>, TestClient, TestUser>(new OpaqueTokenGenerator<TestClient, TestUser>(), new("app"), new("sub", "lee"), Scope.Parse("read"), TimeProvider.System)))) yield return test;
        foreach (var test in DeviceContracts.Cases<TestClient, TestUser>(_ =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var first = new TestUser("u1", "pat");
            var other = new TestUser("u2", "sam");
            users.Register(first, first.Username, new("test"));
            users.Register(other, other.Username, new("test"));
            var client = new TestClient("device");
            clients.Register(client);
            var service = new MemoryDeviceAuthorizationService<TestClient, TestUser>(clients, users, clock);
            return Task.FromResult(new DeviceFixture<TestClient, TestUser>(service, service.OpenHandle, client, first, other, clock));
        })) yield return test;
        foreach (var test in AuthorizationCodeContracts.Cases<TestClient, TestUser>(_ =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            users.Register(new("u", "pat"), "pat", new("test"));
            clients.Register(new("client"));
            var service = new MemoryAuthorizationCodeService<TestClient, TestUser>(clients, users, clock);
            return Task.FromResult(new AuthorizationCodeFixture<TestClient, TestUser>(service, new("client"), new("u", "pat"), clock, service.OpenHandle));
        })) yield return test;
        foreach (var test in AccountContracts.Users<TestUser>(_ =>
        {
            var users = new MemoryUserService<TestUser>();
            var user = new TestUser("u", "pat");
            var password = new Secret("example-password");
            users.Register(user, user.Username, password);
            return Task.FromResult(new UserFixture<TestUser>(users, user, password));
        })) yield return test;

        foreach (var test in AccountContracts.Clients<TestClient, TestUser>(_ =>
        {
            var users = new MemoryUserService<TestUser>();
            var service = new MemoryClientService<TestClient, TestUser>(users);
            var principal = new TestUser("service", "daemon");
            users.Register(principal, principal.Username, new("example-password"));
            var app = new TestClient("native");
            var web = new TestClient("web");
            var key = new Secret("example-client-key");
            service.Register(app);
            service.Register(web, key, principal.Id);
            return Task.FromResult(new ClientFixture<TestClient, TestUser>(service, app, web, key, principal));
        })) yield return test;
    }

    [Fact]
    public void AuthenticationMethods()
    {
        var client = new TestClient("client");
        Assert.Throws<ArgumentException>(() => new AuthenticatedClient<TestClient>(client, default));
        Assert.Throws<FormatException>(() => ClientAuthenticationMethod.Parse(""));
        foreach (var method in new[] { ClientAuthenticationMethod.None, ClientAuthenticationMethod.ClientSecretBasic, ClientAuthenticationMethod.ClientSecretPost })
        {
            var result = new AuthenticatedClient<TestClient>(client, method);
            Assert.Same(client, result.Client);
            Assert.True(result.Method.IsKnown);
            Assert.Equal(method, JsonSerializer.Deserialize<ClientAuthenticationMethod>(JsonSerializer.Serialize(method)));
        }
        Assert.False(ClientAuthenticationMethod.Parse("private_key_jwt").IsKnown);
    }

    [Fact]
    public async Task RegistrationAsync()
    {
        var users = new MemoryUserService<TestUser>();
        var clients = new MemoryClientService<TestClient, TestUser>(users);
        var user = new TestUser("u", "old");
        var client = new TestClient("client");
        var key = new Secret("test");
        users.Register(user, "old", key);
        Assert.Throws<ArgumentException>(() => users.Register(user, "new", new("")));
        Assert.Throws<ArgumentException>(() => users.Register(new TestUser("someone", "old"), "old", key));
        users.Register(user with { Username = "new" }, "new", key);
        var token = TestContext.Current.CancellationToken;
        Assert.Null(await users.GetAuthenticatedAsync("old", "test", token));
        Assert.Null(await users.GetAuthenticatedAsync("new", "\ud800", token));
        Assert.Null(await users.GetAuthenticatedAsync("new", "", token));
        Assert.Null(await users.GetAuthenticatedAsync("new", Secret.Placeholder, token));
        Assert.Null(await clients.GetAuthenticatedAsync("client", "test", token));
        Assert.Throws<ArgumentException>(() => clients.Register(client, new("")));
        Assert.Throws<ArgumentException>(() => clients.Register(client, key, client.Id));
        clients.Register(client, key);
        Assert.Null(await clients.GetAuthenticatedAsync("client", "", token));
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => users.GetAsync("u", cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => clients.GetAuthenticatedAsync("client", "test", cancelled.Token));
    }

    [Fact]
    public async Task AuthorizationCodeConfigurationAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var users = new MemoryUserService<TestUser>();
        var clients = new MemoryClientService<TestClient, TestUser>(users);
        users.Register(new("u", "pat"), "pat", new("test"));
        clients.Register(new("client"));
        var service = new MemoryAuthorizationCodeService<TestClient, TestUser>(clients, users, clock);
        var token = TestContext.Current.CancellationToken;
        var client = new TestClient("client");
        var user = new TestUser("u", "pat");
        var expiry = await service.ExpiresAtAsync(client, user, cancellationToken: token);
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryAuthorizationCodeService<TestClient, TestUser>(clients, users, clock, TimeSpan.Zero));
        Assert.Throws<ArgumentException>(() => new AuthorizationCode<TestClient, TestUser>(new(""), expiry, client, user));
        var context = new AuthenticationContext { AuthTime = clock.GetUtcNow(), Acr = "mfa", Amr = ["otp"] };
        var copy = context with { Amr = ["otp"] };
        Assert.Equal(context, copy);
        Assert.Equal(context.GetHashCode(), copy.GetHashCode());
        Assert.Throws<ArgumentException>(() => new AuthenticationContext { Amr = default });
        var record = new AuthorizationCode<TestClient, TestUser>(new("one"), expiry, client, user) { Scope = Scope.Parse("read"), AuthenticationContext = context };
        await service.SaveAsync(record, token);
        var result = await service.OpenHandle().GetAsync("one", token);
        Assert.NotNull(result);
        Assert.Equal("read", result.Scope?.ToString());
        Assert.Equal(clock.GetUtcNow(), result.AuthenticationContext?.AuthTime);
        Assert.Equal("mfa", result.AuthenticationContext?.Acr);
        Assert.Equal("otp", Assert.Single(context.Amr));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SaveAsync(record, token));
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.GenerateCodeAsync(client, user, cancellationToken: cancelled.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.RevokeAsync("one", cancelled.Token));
        Assert.True(await service.RevokeAsync("one", token));
        var actor = new ActorClaim("subject", "app");
        for (int i = 1; i < ActorClaim.MaxDepth; i++) actor = new ActorClaim("subject", "app", actor);
        Assert.Equal("subject", actor.Sub);
        Assert.Equal("app", actor.ClientId);
        Assert.Throws<ArgumentException>(() => new ActorClaim("s", "c", actor));
    }

    [Fact]
    public async Task MissingClaimHookFailsContractAsync()
    {
        var tests = RotationContracts.Held<TestClient, TestUser>((_, _) =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            var users = new MemoryUserService<TestUser>();
            var clients = new MemoryClientService<TestClient, TestUser>(users);
            var client = new TestClient("app");
            var user = new TestUser("u", "pat");
            clients.Register(client);
            users.Register(user, user.Username, new("password"));
            var store = new MemoryTokenStore<TestClient, TestUser>(clients, users, clock);
            return Task.FromResult(new RotationFixture<TestClient, TestUser>(store, store, ct => Task.FromResult(new RotationHandle<TestClient, TestUser>(store.OpenHandle())), client, user, clock));
        });
        foreach (var test in tests)
        {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => test.RunAsync(TestContext.Current.CancellationToken));
            Assert.Contains("AfterClaimAsync", error.Message, StringComparison.Ordinal);
        }
    }
}
