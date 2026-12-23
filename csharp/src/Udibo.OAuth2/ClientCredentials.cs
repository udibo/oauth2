namespace Udibo.OAuth2;

/// <summary>Credentials presented at an OAuth endpoint. Identification without a secret is never proof of client identity.</summary>
/// <example><code>
/// static string Application(ClientCredentials credentials) =&gt; credentials.ClientId;
/// </code></example>
public sealed class ClientCredentials
{
    private ClientCredentials(string id, Secret? secret, ClientAuthenticationMethod method)
    {
        ClientId = id;
        ClientSecret = secret;
        Method = method;
    }

    /// <summary>Decoded registration identifier.</summary>
    public string ClientId { get; }
    /// <summary>Presented secret, or null if absent.</summary>
    public Secret? ClientSecret { get; }
    /// <summary>Method presented. An empty password counts as none.</summary>
    public ClientAuthenticationMethod Method { get; }

    /// <summary>Extracts unverified credentials using the request headers and the ordered, decoded form fields.</summary>
    public static ClientCredentials Extract(HttpRequestMessage request, IReadOnlyList<KeyValuePair<string, string>> form)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(form);
        string? id = null, secret = null;
        bool assertion = false;
        foreach (var pair in form)
        {
            switch (pair.Key)
            {
                case "client_id" when id != null:
                case "client_secret" when secret != null:
                    throw Invalid(pair.Key + " parameter must not be repeated");
                case "client_id": id = pair.Value ?? throw Invalid("missing client_id"); break;
                case "client_secret": secret = pair.Value ?? throw Invalid("missing client_secret"); break;
                case "client_assertion": case "client_assertion_type": assertion = true; break;
            }
        }
        string? authorization = null;
        if (request.Headers.NonValidated.TryGetValues("Authorization", out var headers))
        {
            if (headers.Count != 1) throw Invalid("multiple client authentication methods");
            authorization = headers.First();
        }
        bool basic = authorization != null && authorization.Split(',').Any(part =>
        {
            var text = part.AsSpan().TrimStart(" \t");
            return text.StartsWith("Basic", StringComparison.OrdinalIgnoreCase) && (text.Length == 5 || text[5] is ' ' or '\t');
        });
        if ((basic ? 1 : 0) + (secret != null ? 1 : 0) + (assertion ? 1 : 0) > 1) throw Invalid("multiple client authentication methods");
        if (basic)
        {
            var credentials = BasicAuth.ParseOrNull(authorization, out var reason) ?? throw Refused(reason);
            if (id != null && id != credentials.Name) throw Invalid("client_id does not match the Basic credentials");
            return new(credentials.Name, credentials.Password, credentials.Password.Expose().Length == 0 ? ClientAuthenticationMethod.None : ClientAuthenticationMethod.ClientSecretBasic);
        }
        if (id == null) throw Refused(string.IsNullOrEmpty(authorization) ? "client authentication required" : "unsupported authorization header");
        if (id.Length == 0 || secret == Secret.Placeholder) throw Refused();
        return new(id, secret == null ? null : new(secret), string.IsNullOrEmpty(secret) ? ClientAuthenticationMethod.None : ClientAuthenticationMethod.ClientSecretPost);
    }

    /// <summary>Authenticates parsed credentials. Only permit identification without a secret for grants supporting public clients.</summary>
    public Task<AuthenticatedClient<TClient>> AuthenticateAsync<TClient, TUser>(IClientService<TClient, TUser> clients, bool requireSecret = true, CancellationToken cancellationToken = default)
        where TClient : class, IClient where TUser : class, IUser
        => ResolveAsync(clients, requireSecret, false, cancellationToken);

    internal async Task<AuthenticatedClient<TClient>> ResolveAsync<TClient, TUser>(IClientService<TClient, TUser> clients, bool requireSecret, bool identifyOnly, CancellationToken cancellationToken)
        where TClient : class, IClient where TUser : class, IUser
    {
        ArgumentNullException.ThrowIfNull(clients);
        cancellationToken.ThrowIfCancellationRequested();
        if (requireSecret && Method == ClientAuthenticationMethod.None) throw Refused();
        TClient? client;
        string? actualId;
        try
        {
            client = identifyOnly ? await clients.GetAsync(ClientId, cancellationToken).ConfigureAwait(false) : await clients.GetAuthenticatedAsync(ClientId, ClientSecret?.Expose(), cancellationToken).ConfigureAwait(false);
            actualId = client?.Id;
        }
        catch (OAuth2Exception error) when (error.Status < 500) { throw Refused(); }
        catch (Exception error)
        {
            _ = OAuth2Exception.FromException(error, cancellationToken);
            throw new OAuth2Exception(ErrorCode.ServerError, new() { Cause = error });
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (client == null) throw Refused();
        if (actualId != ClientId) throw new OAuth2Exception(ErrorCode.ServerError);
        return new(client, identifyOnly ? ClientAuthenticationMethod.None : Method);
    }

    private static OAuth2Exception Refused(string message = "client authentication failed") => new(ErrorCode.InvalidClient, new() { Message = message });
    private static OAuth2Exception Invalid(string description) => new(ErrorCode.InvalidRequest, new() { Message = description });
}
