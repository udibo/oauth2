namespace Udibo.OAuth2;

public sealed partial class DirectClient
{
    /// <summary>Whether the client can authenticate with its registered secret.</summary>
    public bool IsConfidential => options.ClientSecret is not null;

    /// <summary>Request and store a client credentials grant. A successful grant replaces the
    /// current session. Use a dedicated client for machine requests. Omit scope to use the
    /// configured default or pass an empty scope to omit the parameter.</summary>
    public async Task<TokenBundle> GetClientCredentialsTokenAsync(Scope? scope = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (!IsConfidential) throw new InvalidOperationException("Client credentials require a confidential client.");
        var order = Interlocked.Increment(ref started);
        var fields = new Dictionary<string, string>(StringComparer.Ordinal) { ["grant_type"] = GrantType.ClientCredentials.ToString() };
        if ((scope ?? options.Scope) is { Tokens.Count: > 0 } requested) fields.Add("scope", requested.ToString());
        var (endpoints, metadata) = await ResolveAsync(cancellationToken).ConfigureAwait(false);
        var result = await ExchangeAsync(fields, endpoints, metadata, default, null, cancellationToken).ConfigureAwait(false);
        var bundle = await SaveAsync(order, result, false, cancellationToken).ConfigureAwait(false);
        Notify(new ClientEventArgs.Authenticated(bundle));
        return bundle;
    }
}
