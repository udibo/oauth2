using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Testing;

/// <summary>Process-local test store with atomic claims. Share one instance across handles.</summary>
public sealed class MemoryAuthorizationCodeService<TClient, TUser> : IAuthorizationCodeService<TClient, TUser>
    where TClient : class, IClient where TUser : class, IUser
{
    private sealed record StoredAuthorizationCode(object Generation, string ClientId, string UserId, DateTimeOffset ExpiresAt, Scope? Scope,
        string? Redirect, string? Challenge, string? Method, string? Nonce, AuthenticationContext? Context, string? Resource, ActorClaim? Actor);
    private readonly ConcurrentDictionary<string, StoredAuthorizationCode> codes = new(StringComparer.Ordinal);
    private readonly IClientService<TClient, TUser> clients;
    private readonly IUserService<TUser> users;
    private readonly TimeProvider clock;
    private readonly TimeSpan lifetime;
    private static readonly UTF8Encoding Strict = new(false, true);

    /// <summary>Creates a store with a ten-minute lifetime by default.</summary>
    public MemoryAuthorizationCodeService(IClientService<TClient, TUser> clients, IUserService<TUser> users, TimeProvider? clock = null, TimeSpan? lifetime = null)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(users);
        this.clients = clients;
        this.users = users;
        this.clock = clock ?? TimeProvider.System;
        this.lifetime = lifetime ?? TimeSpan.FromSeconds(ProtocolDefaults.AuthorizationCodeLifetime);
        if (this.lifetime < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(lifetime));
    }

    /// <summary>Opens an independent service handle sharing the same registrations and atomic code store.</summary>
    public MemoryAuthorizationCodeService<TClient, TUser> OpenHandle() => new(this);

    private MemoryAuthorizationCodeService(MemoryAuthorizationCodeService<TClient, TUser> other)
        : this(other.clients, other.users, other.clock, other.lifetime) => codes = other.codes;

    private static string Key(string code)
    {
        byte[] bytes = Strict.GetBytes(code);
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <inheritdoc/>
    public Task<Secret> GenerateCodeAsync(TClient client, TUser user, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(new Secret(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32))));
    }

    /// <inheritdoc/>
    public Task<DateTimeOffset> ExpiresAtAsync(TClient client, TUser user, Scope? scope = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(clock.GetUtcNow() + lifetime);
    }

    /// <inheritdoc/>
    public Task<AuthorizationCode<TClient, TUser>> SaveAsync(AuthorizationCode<TClient, TUser> code, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(code);
        cancellationToken.ThrowIfCancellationRequested();
        var stored = new StoredAuthorizationCode(new object(), code.Client.Id, code.User.Id, code.ExpiresAt, code.Scope, code.RedirectUri,
            code.Challenge, code.ChallengeMethod, code.Nonce, code.AuthenticationContext, code.Resource, code.Actor);
        if (!codes.TryAdd(Key(code.Code.Expose()), stored)) throw new InvalidOperationException("Code already registered.");
        return Task.FromResult(code);
    }

    /// <inheritdoc/>
    public async Task<AuthorizationCode<TClient, TUser>?> GetAsync(string code, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (string.IsNullOrEmpty(code) || code == Secret.Placeholder || !codes.TryGetValue(Key(code), out var stored)) return null;
        var client = await clients.GetAsync(stored.ClientId, cancellationToken).ConfigureAwait(false);
        var user = await users.GetAsync(stored.UserId, cancellationToken).ConfigureAwait(false);
        if (client == null || user == null || client.Id != stored.ClientId || user.Id != stored.UserId) return null;
        return new AuthorizationCode<TClient, TUser>(new Secret(code), stored.ExpiresAt, client, user)
        {
            Scope = stored.Scope,
            RedirectUri = stored.Redirect,
            Challenge = stored.Challenge,
            ChallengeMethod = stored.Method,
            Nonce = stored.Nonce,
            AuthenticationContext = stored.Context,
            Resource = stored.Resource,
            Actor = stored.Actor
        };
    }

    internal bool Claim(string code, Action prepare, CancellationToken cancellationToken)
    {
        var key = Key(code);
        if (!codes.TryGetValue(key, out var entry)) return false;
        prepare();
        cancellationToken.ThrowIfCancellationRequested();
        return codes.TryRemove(new KeyValuePair<string, StoredAuthorizationCode>(key, entry));
    }

    /// <inheritdoc/>
    public Task<bool> RevokeAsync(string code, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(!string.IsNullOrEmpty(code) && code != Secret.Placeholder && codes.TryRemove(Key(code), out _));
    }
}
