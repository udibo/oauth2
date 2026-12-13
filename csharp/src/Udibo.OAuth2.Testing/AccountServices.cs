namespace Udibo.OAuth2.Testing;

/// <summary>Thread-safe test fixture retaining wrapped passwords in memory. Use a password hashing service for real accounts.</summary>
/// <example><code>
/// static MemoryUserService&lt;IUser&gt; Users(MemoryAuthorizationServer&lt;IClient, IUser&gt; issuer) =&gt;
///     issuer.Users;
/// </code></example>
public sealed class MemoryUserService<TUser> : IUserService<TUser> where TUser : class, IUser
{
    private sealed record Entry(TUser User, string Username, Secret Password);
    private readonly Lock gate = new();
    private readonly Dictionary<string, Entry> users = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Entry> names = new(StringComparer.Ordinal);

    internal TUser? First { get { lock (gate) return users.Values.FirstOrDefault()?.User; } }

    /// <summary>Adds or replaces a test account, removing its previous username atomically.</summary>
    public void Register(TUser user, string username, Secret password)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(username);
        ArgumentNullException.ThrowIfNull(password);
        if (password.Expose().Length == 0) throw new ArgumentException("Password cannot be empty.", nameof(password));
        string id = user.Id;
        ArgumentException.ThrowIfNullOrEmpty(id, nameof(user));
        lock (gate)
        {
            if (names.TryGetValue(username, out var other) && other.User.Id != id)
                throw new ArgumentException("Username already registered.", nameof(username));
            if (users.TryGetValue(id, out var previous)) names.Remove(previous.Username);
            names[username] = users[id] = new(user, username, password);
        }
    }

    /// <inheritdoc/>
    public Task<TUser?> GetAsync(string id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) return Task.FromResult(users.GetValueOrDefault(id)?.User);
    }

    /// <inheritdoc/>
    public Task<TUser?> GetAuthenticatedAsync(string username, string password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        cancellationToken.ThrowIfCancellationRequested();
        if (password == Secret.Placeholder) return Task.FromResult<TUser?>(null);
        Entry? entry;
        lock (gate) entry = names.GetValueOrDefault(username);
        return Task.FromResult(entry != null && entry.Password.MatchesPresented(password) ? entry.User : null);
    }
}

/// <summary>Thread-safe test registration service. Clients and users must retain stable identifiers.</summary>
/// <example><code>
/// static MemoryClientService&lt;IClient, IUser&gt; Clients(MemoryAuthorizationServer&lt;IClient, IUser&gt; issuer) =&gt;
///     issuer.Clients;
/// </code></example>
public sealed class MemoryClientService<TClient, TUser> : IClientService<TClient, TUser>
    where TClient : class, IClient where TUser : class, IUser
{
    private sealed record Entry(TClient Client, Secret? Secret, string? UserId);
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, Entry> clients = new(StringComparer.Ordinal);
    private readonly IUserService<TUser> users;

    /// <summary>Creates a service using the indicated test user directory.</summary>
    public MemoryClientService(IUserService<TUser> users)
    {
        ArgumentNullException.ThrowIfNull(users);
        this.users = users;
    }

    /// <summary>Adds or replaces a registration. Omit secret for a public client.</summary>
    public void Register(TClient client, Secret? secret = null, string? userId = null)
    {
        string id = Subjects.Resolve(client, null);
        if (secret?.Expose().Length == 0) throw new ArgumentException("Secret cannot be empty.", nameof(secret));
        if (userId == id || userId is "") throw new ArgumentException("Invalid associated user ID.", nameof(userId));
        clients[id] = new(client, secret, userId);
    }

    /// <inheritdoc/>
    public Task<TClient?> GetAsync(string id, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(clients.GetValueOrDefault(id)?.Client);
    }

    /// <inheritdoc/>
    public Task<TClient?> GetAuthenticatedAsync(string id, string? secret, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (secret == Secret.Placeholder || !clients.TryGetValue(id, out var entry)) return Task.FromResult<TClient?>(null);
        bool valid = entry.Secret is null ? string.IsNullOrEmpty(secret) :
            secret is not null && entry.Secret.MatchesPresented(secret);
        return Task.FromResult(valid ? entry.Client : null);
    }

    /// <inheritdoc/>
    public Task<TUser?> GetUserAsync(TClient client, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        cancellationToken.ThrowIfCancellationRequested();
        return clients.TryGetValue(client.Id, out var entry) && entry.UserId != null ?
            users.GetAsync(entry.UserId, cancellationToken) : Task.FromResult<TUser?>(null);
    }
}
