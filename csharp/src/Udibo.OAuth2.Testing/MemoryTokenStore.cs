using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Testing;

/// <summary>In-process token fixture. Handles share one commit lock and immutable snapshots.
/// Credentials are indexed by digest. A refresh lookup cannot reconstruct the access secret.</summary>
/// <example><code>
/// static MemoryTokenStore&lt;IClient, IUser&gt; Tokens(MemoryAuthorizationServer&lt;IClient, IUser&gt; issuer) =&gt;
///     issuer.Tokens;
/// </code></example>
public sealed class MemoryTokenStore<TClient, TUser> : IRefreshTokenStore<TClient, TUser>, IAuthorizationCodeTokenStore<TClient, TUser>, IDeviceCodeTokenStore<TClient, TUser>
    where TClient : class, IClient where TUser : class, IUser
{
    private sealed record StoredToken(string Access, string? Refresh, string Client, string? User, DateTimeOffset? AccessExpiry,
        DateTimeOffset? RefreshExpiry, string? Family, DateTimeOffset? Anchor, Scope? Scope, Scope? RefreshScope, string? Resource, ActorClaim? Actor,
        TokenConfirmation? Confirmation, AuthenticationContext? Context, string? Parent, string? Code, string? Verifier, DateTimeOffset? Rotated = null);
    private sealed record Replay(string Client, string? Verifier, ImmutableHashSet<string> Access, ImmutableHashSet<string> Families);
    private sealed record Snapshot
    {
        internal ImmutableDictionary<string, StoredToken> Access { get; init; } = ImmutableDictionary<string, StoredToken>.Empty;
        internal ImmutableDictionary<string, StoredToken> Refresh { get; init; } = ImmutableDictionary<string, StoredToken>.Empty;
        internal ImmutableDictionary<string, StoredToken> Revoked { get; init; } = ImmutableDictionary<string, StoredToken>.Empty;
        internal ImmutableDictionary<string, Replay> Codes { get; init; } = ImmutableDictionary<string, Replay>.Empty;
        internal ImmutableHashSet<string> Families { get; init; } = ImmutableHashSet<string>.Empty;
        internal ImmutableHashSet<string> Used { get; init; } = ImmutableHashSet<string>.Empty;

        // Count only entries in Access. Revoked entries cannot keep descendants live.
        private int ChildCount { get; init; }

        internal bool Live(StoredToken entry)
        {
            while (entry.Parent != null)
                if (!Access.TryGetValue(entry.Parent, out entry!)) return false;
            return true;
        }

        internal Snapshot Insert(StoredToken entry)
        {
            if (Used.Contains(entry.Access) || entry.Refresh != null && (Used.Contains(entry.Refresh) || entry.Refresh == entry.Access))
                throw new InvalidOperationException("Credential reused.");
            if (entry.Parent != null && !Live(entry)) throw new InvalidOperationException("Missing token exchange parent.");
            var result = this with { Used = Used.Add(entry.Access) };
            if (entry.Code is { } code)
            {
                var replay = Codes.GetValueOrDefault(code) ?? new Replay(entry.Client, entry.Verifier, [], []);
                if (replay.Client != entry.Client || replay.Verifier != entry.Verifier) throw new InvalidOperationException("Inconsistent replay binding.");
                replay = replay with { Access = replay.Access.Add(entry.Access), Families = entry.Family == null ? replay.Families : replay.Families.Add(entry.Family) };
                result = result with { Codes = Codes.SetItem(code, replay) };
            }
            if (entry.Refresh is { } refresh)
            {
                result = result with { Used = result.Used.Add(refresh) };
                if (entry.Family != null && Families.Contains(entry.Family)) return result with { Revoked = Revoked.Add(refresh, entry) };
                result = result with { Refresh = Refresh.Add(refresh, entry) };
            }
            return result with { Access = Access.Add(entry.Access, entry), ChildCount = ChildCount + (entry.Parent == null ? 0 : 1) };
        }

        internal Snapshot Remove(StoredToken entry, DateTimeOffset? rotated = null)
        {
            if (!Access.ContainsKey(entry.Access)) return this;
            var result = RemoveOne(entry, rotated);
            if (result.ChildCount == 0) return result;
            foreach (var child in result.Access.Values)
                if (child.Parent != null && !result.Live(child)) result = result.RemoveOne(child, null);
            return result;
        }

        private Snapshot RemoveOne(StoredToken entry, DateTimeOffset? rotated)
        {
            var result = this with { Access = Access.Remove(entry.Access), ChildCount = ChildCount - (entry.Parent == null ? 0 : 1) };
            return entry.Refresh is { } hash ? result with { Refresh = Refresh.Remove(hash), Revoked = Revoked.Add(hash, entry with { Rotated = rotated }) } : result;
        }

        internal Snapshot EndFamily(string family)
        {
            var result = this with { Families = Families.Add(family) };
            foreach (var entry in Access.Values)
                if (entry.Family == family) result = result.Remove(entry);
            return result;
        }
    }
    private sealed class State
    {
        internal readonly Lock Gate = new();
        internal Snapshot Data = new();
    }
    private readonly State state = new();
    private readonly IClientService<TClient, TUser> clients;
    private readonly IUserService<TUser> users;
    private readonly TimeProvider clock;
    private readonly MemoryAuthorizationCodeService<TClient, TUser>? codes;
    private readonly MemoryDeviceAuthorizationService<TClient, TUser>? devices;
    private static readonly UTF8Encoding Strict = new(false, true);

    /// <summary>Use the same code and device services as the grants that perform the exchanges.</summary>
    public MemoryTokenStore(IClientService<TClient, TUser> clients, IUserService<TUser> users, TimeProvider? clock = null,
        MemoryAuthorizationCodeService<TClient, TUser>? codes = null, MemoryDeviceAuthorizationService<TClient, TUser>? devices = null)
    {
        this.clients = clients ?? throw new ArgumentNullException(nameof(clients));
        this.users = users ?? throw new ArgumentNullException(nameof(users));
        this.clock = clock ?? TimeProvider.System;
        this.codes = codes;
        this.devices = devices;
    }

    private MemoryTokenStore(MemoryTokenStore<TClient, TUser> source) : this(source.clients, source.users, source.clock, source.codes, source.devices) => state = source.state;

    /// <summary>Opens an independent service instance over the same committed state.</summary>
    public MemoryTokenStore<TClient, TUser> OpenHandle() => new(this);

    private static string? Digest(string? value)
    {
        if (string.IsNullOrEmpty(value) || value == Secret.Placeholder) return null;
        byte[] bytes = Strict.GetBytes(value);
        try { return Convert.ToHexStringLower(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static string Required(string value) => Digest(value) ?? throw new ArgumentException("An empty or redacted credential cannot be persisted.", nameof(value));

    private static StoredToken Prepare(Token<TClient, TUser> token, RefreshToken<TClient, TUser>? pair = null, string? code = null)
    {
        _ = Subjects.Resolve(token.Client, token.User);
        return new(Required(token.AccessToken.Expose()), pair == null ? null : Required(pair.Credential.Expose()), token.Client.Id, token.User?.Id,
            token.AccessTokenExpiresAt, pair?.RefreshTokenExpiresAt, pair?.FamilyId, pair?.FamilyCreatedAt, token.Scope, pair?.RefreshScope, token.Resource,
            token.Actor, token.Confirmation, token.AuthenticationContext, token.ExchangedFrom, code ?? (token.Code is null ? null : Required(token.Code.Expose())), token.CodeVerifierHash);
    }

    private async Task<Token<TClient, TUser>?> RestoreAsync(StoredToken entry, string access, CancellationToken cancellationToken)
    {
        var client = await clients.GetAsync(entry.Client, cancellationToken).ConfigureAwait(false);
        var user = entry.User == null ? null : await users.GetAsync(entry.User, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (client == null || client.Id != entry.Client || user?.Id != entry.User) return null;
        return new(new(access), client, user)
        {
            AccessTokenExpiresAt = entry.AccessExpiry,
            Scope = entry.Scope,
            Resource = entry.Resource,
            Actor = entry.Actor,
            Confirmation = entry.Confirmation,
            AuthenticationContext = entry.Context,
            ExchangedFrom = entry.Parent,
            CodeVerifierHash = entry.Verifier
        };
    }

    /// <inheritdoc/>
    public async Task<Token<TClient, TUser>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Digest(accessToken) is not { } key) return null;
        StoredToken? entry;
        lock (state.Gate) entry = state.Data.Access.GetValueOrDefault(key);
        if (entry == null) return null;
        var result = await RestoreAsync(entry, accessToken, cancellationToken).ConfigureAwait(false);
        lock (state.Gate) return ReferenceEquals(entry, state.Data.Access.GetValueOrDefault(key)) && state.Data.Live(entry) ? result : null;
    }

    private async Task<RefreshToken<TClient, TUser>?> FindAsync(string value, bool revoked, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Digest(value) is not { } key) return null;
        StoredToken? Find() => (revoked ? state.Data.Revoked : state.Data.Refresh).GetValueOrDefault(key);
        StoredToken? entry;
        lock (state.Gate) entry = Find();
        if (entry == null) return null;
        var token = await RestoreAsync(entry, "", cancellationToken).ConfigureAwait(false);
        lock (state.Gate) if (token == null || !ReferenceEquals(entry, Find()) || !revoked && !state.Data.Live(entry)) return null;
        return new(token, new(value)) { RefreshTokenExpiresAt = entry.RefreshExpiry, FamilyId = entry.Family, FamilyCreatedAt = entry.Anchor, RefreshScope = entry.RefreshScope, RotatedAt = entry.Rotated };
    }
    /// <inheritdoc/>
    public Task<RefreshToken<TClient, TUser>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default) => FindAsync(refreshToken, false, cancellationToken);
    /// <inheritdoc/>
    public Task<RefreshToken<TClient, TUser>?> GetRevokedRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default) => FindAsync(refreshToken, true, cancellationToken);

    private void Insert(StoredToken entry, CancellationToken cancellationToken)
    {
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            state.Data = state.Data.Insert(entry);
        }
    }
    /// <inheritdoc/>
    public Task<Token<TClient, TUser>> SaveAsync(Token<TClient, TUser> token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        Insert(Prepare(token), cancellationToken);
        return Task.FromResult(token);
    }
    /// <inheritdoc/>
    public Task<RefreshToken<TClient, TUser>> SaveRefreshTokenAsync(RefreshToken<TClient, TUser> token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(token);
        Insert(Prepare(token.Token, token), cancellationToken);
        return Task.FromResult(token);
    }

    /// <inheritdoc/>
    public Task<bool> RevokeAsync(string value, TokenTypeHint tokenType, CancellationToken cancellationToken = default)
    {
        var key = Digest(value);
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (key == null) return Task.FromResult(false);
            var entries = tokenType == TokenTypeHint.RefreshToken ? state.Data.Refresh : state.Data.Access;
            if (!entries.TryGetValue(key, out var entry)) return Task.FromResult(false);
            state.Data = state.Data.Remove(entry);
            return Task.FromResult(true);
        }
    }
    /// <inheritdoc/>
    public Task<bool> RevokeFamilyAsync(string familyId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(familyId);
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var before = state.Data.Access.Count;
            state.Data = state.Data.EndFamily(familyId);
            return Task.FromResult(before != state.Data.Access.Count);
        }
    }
    /// <inheritdoc/>
    public Task<bool> RevokeByUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(userId);
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = state.Data;
            var families = result.Access.Values.Concat(result.Revoked.Values).Where(t => t.User == userId).Select(t => t.Family).OfType<string>().Distinct(StringComparer.Ordinal);
            foreach (var family in families) result = result.EndFamily(family);
            foreach (var entry in result.Access.Values)
                if (entry.User == userId) result = result.Remove(entry);
            bool removed = state.Data.Access.Count != result.Access.Count;
            state.Data = result;
            return Task.FromResult(removed);
        }
    }
    /// <inheritdoc/>
    public Task<bool> RevokeCodeAsync(string code, TClient? client, string? codeVerifierHash, CancellationToken cancellationToken = default)
    {
        var key = Digest(code);
        var id = client?.Id;
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = state.Data;
            if (key == null || !result.Codes.TryGetValue(key, out var replay) || client != null && id != replay.Client ||
                codeVerifierHash != null && codeVerifierHash != replay.Verifier) return Task.FromResult(false);
            foreach (var family in replay.Families) result = result.EndFamily(family);
            foreach (var access in replay.Access)
                if (result.Access.TryGetValue(access, out var entry)) result = result.Remove(entry);
            state.Data = result with { Codes = result.Codes.Remove(key) };
            return Task.FromResult(true);
        }
    }

    /// <inheritdoc/>
    public Task<RefreshToken<TClient, TUser>?> RotateAsync(RefreshToken<TClient, TUser> current, RefreshToken<TClient, TUser> successor, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(successor);
        var key = Required(current.Credential.Expose());
        var replacement = Prepare(successor.Token, successor);
        lock (state.Gate)
        {
            var instant = clock.GetUtcNow();
            cancellationToken.ThrowIfCancellationRequested();
            var data = state.Data;
            if (!data.Refresh.TryGetValue(key, out var stored) || !data.Live(stored) ||
                stored.Family != null && data.Families.Contains(stored.Family) || replacement.Family != null && data.Families.Contains(replacement.Family))
                return Task.FromResult<RefreshToken<TClient, TUser>?>(null);
            state.Data = data.Remove(stored, instant).Insert(replacement);
            return Task.FromResult<RefreshToken<TClient, TUser>?>(successor);
        }
    }
    /// <inheritdoc/>
    public Task<bool> HasLiveRefreshTokenAsync(string familyId, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(familyId);
        lock (state.Gate)
        {
            var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(state.Data.Refresh.Values.Any(t => t.Family == familyId && state.Data.Live(t) && (t.RefreshExpiry == null || t.RefreshExpiry.Value.ToUnixTimeMilliseconds() > now)));
        }
    }
    /// <inheritdoc/>
    public Task<bool> IsWithinReplayGraceAsync(RefreshToken<TClient, TUser> tombstone, TimeSpan grace, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(tombstone);
        var key = Required(tombstone.Credential.Expose());
        lock (state.Gate)
        {
            var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(state.Data.Revoked.GetValueOrDefault(key)?.Rotated is { } rotated && now - rotated.ToUnixTimeMilliseconds() <= grace.TotalMilliseconds);
        }
    }

    private Task<CodeExchangeOutcome<TClient, TUser>> Exchange(string presented, IssuedToken<TClient, TUser> token, bool device, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(token);
        var hash = Required(presented);
        var pair = token switch
        {
            IssuedToken<TClient, TUser>.Access => null,
            IssuedToken<TClient, TUser>.WithRefresh combined => combined.Refresh,
            _ => throw new ArgumentException("Unknown issuance.", nameof(token))
        };
        var entry = Prepare(token.Token, pair, device ? null : hash);
        CodeExchangeOutcome<TClient, TUser> success = new CodeExchangeOutcome<TClient, TUser>.Exchanged(token);
        lock (state.Gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var result = state.Data;
            void Stage() => result = state.Data.Insert(entry);
            bool won = device ? devices!.Claim(presented, Stage, cancellationToken) : codes!.Claim(presented, Stage, cancellationToken);
            if (won) state.Data = result;
            return Task.FromResult(won ? success : new CodeExchangeOutcome<TClient, TUser>.Claimed());
        }
    }

    /// <inheritdoc/>
    public Task<CodeExchangeOutcome<TClient, TUser>> ExchangeCodeAsync(string code, AuthorizationCode<TClient, TUser> authorizationCode, IssuedToken<TClient, TUser> token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorizationCode);
        if (codes == null) throw new InvalidOperationException("Configure the authorization code service before exchanging codes.");
        return Exchange(code, token, false, cancellationToken);
    }
    /// <inheritdoc/>
    public Task<CodeExchangeOutcome<TClient, TUser>> ExchangeDeviceCodeAsync(string deviceCode, DeviceAuthorization<TClient, TUser> authorization, IssuedToken<TClient, TUser> token, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(authorization);
        if (devices == null) throw new InvalidOperationException("Configure the device authorization service before exchanging codes.");
        return Exchange(deviceCode, token, true, cancellationToken);
    }
}
