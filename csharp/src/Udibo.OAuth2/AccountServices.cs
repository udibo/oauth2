namespace Udibo.OAuth2;

/// <summary>Client registrations and authentication for an application's own client and user types.</summary>
/// <example><code>
/// static Task&lt;IClient?&gt; FindAsync(IClientService&lt;IClient, IUser&gt; clients, string id) =&gt; clients.GetAsync(id);
/// </code></example>
public interface IClientService<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Returns a registered client by exact ID, or null.</summary>
    Task<TClient?> GetAsync(string id, CancellationToken cancellationToken = default);
    /// <summary>Checks a presented secret. Null or empty denotes an unauthenticated public client only.</summary>
    Task<TClient?> GetAuthenticatedAsync(string id, string? secret, CancellationToken cancellationToken = default);
    /// <summary>Returns null for a machine token or a separate service principal. Never return the human owner (RFC 9700 section 4.15).</summary>
    Task<TUser?> GetUserAsync(TClient client, CancellationToken cancellationToken = default);
}

/// <summary>User lookups and credential checks for the application's own user type.</summary>
/// <example><code>
/// static Task&lt;IUser?&gt; FindAsync(IUserService&lt;IUser&gt; users, string id) =&gt; users.GetAsync(id);
/// </code></example>
public interface IUserService<TUser> where TUser : class, IUser
{
    /// <summary>Returns the account with this exact ID, or null.</summary>
    Task<TUser?> GetAsync(string id, CancellationToken cancellationToken = default);
    /// <summary>Returns the account for a verified username and nonempty password, or null. Decline accounts requiring MFA because the password grant performs no additional factor check.</summary>
    Task<TUser?> GetAuthenticatedAsync(string username, string password, CancellationToken cancellationToken = default);
}

/// <summary>A verified registration paired with the method the authenticator actually checked.</summary>
/// <example><code>
/// static bool UsedBasic(AuthenticatedClient&lt;IClient&gt; caller) =&gt;
///     caller.Method == ClientAuthenticationMethod.ClientSecretBasic;
/// </code></example>
public sealed class AuthenticatedClient<TClient> where TClient : class, IClient
{
    /// <summary>Records a completed authentication decision, including public identification via none.</summary>
    public AuthenticatedClient(TClient client, ClientAuthenticationMethod method)
    {
        ArgumentNullException.ThrowIfNull(client);
        if (method == default) throw new ArgumentException("Expected an authentication method.", nameof(method));
        Client = client;
        Method = method;
    }
    /// <summary>The resolved client.</summary>
    public TClient Client { get; }
    /// <summary>Verified method, independent of other untrusted request fields.</summary>
    public ClientAuthenticationMethod Method { get; }
}
