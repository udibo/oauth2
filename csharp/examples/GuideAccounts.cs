// Types used by the runnable guides. This single-process fixture exercises
// sign-up and sign-in only. Unsupported account operations fail explicitly.
internal sealed record GuideUser(string Id, string Email) : IUser;
internal sealed record GuideWorker(string Id) : IClient
{
    public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.ClientCredentials };
    public AccessTokenFormat AccessTokenFormat => AccessTokenFormat.Opaque;
}

internal sealed class GuideAccounts : IIdentityUserStore<GuideUser>
{
    private readonly Dictionary<string, (GuideUser User, PasswordCredential Credential)> accounts = new(StringComparer.Ordinal);

    public Task<GuideUser> CreateAsync(System.Text.Json.Nodes.JsonObject profile, PasswordCredential credential,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var email = Identifiers.FoldEmail(profile["email"]!.GetValue<string>());
        var user = new GuideUser(Guid.NewGuid().ToString("N"), email);
        lock (accounts)
        {
            if (!accounts.TryAdd(email, (user, credential))) throw new IdentityException(IdentityErrorCode.IdentifierTaken);
        }
        return Task.FromResult(user);
    }

    public Task<GuideUser?> FindByIdentifierAsync(string identifier, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (accounts) return Task.FromResult(accounts.TryGetValue(identifier, out var row) ? row.User : null);
    }

    public Task<PasswordCredential?> GetCredentialAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (accounts) return Task.FromResult<PasswordCredential?>(accounts.Values.FirstOrDefault(row => row.User.Id == userId).Credential);
    }

    public Task<GuideUser?> FindByEmailAsync(string email, CancellationToken cancellationToken = default)
        => FindByIdentifierAsync(Identifiers.FoldEmail(email), cancellationToken);
    public Task<string?> EmailOfAsync(GuideUser user, CancellationToken cancellationToken = default)
        => Task.FromResult<string?>(user.Email);
    public Task MarkEmailVerifiedAsync(string userId, string? email = null, CancellationToken cancellationToken = default)
        => throw new NotSupportedException();
    public Task SetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default)
        => throw new NotSupportedException();
    public Task<int> ResetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default)
        => throw new NotSupportedException();
    public Task<bool> ReplaceCredentialAsync(string userId, PasswordCredential? expected, PasswordCredential replacement,
        CancellationToken cancellationToken = default) => throw new NotSupportedException();
}
