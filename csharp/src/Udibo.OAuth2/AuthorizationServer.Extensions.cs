using System.Collections.Immutable;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>An application-defined OAuth grant. Use a dedicated slot for every built-in type.</summary>
/// <example><code>
/// static Task&lt;GrantIssuance&lt;IClient, IUser&gt;&gt; PrepareAsync(
///     ExtensionGrant&lt;IClient, IUser&gt; grant, GrantRequest&lt;IClient, IUser&gt; request, CancellationToken ct) =&gt;
///     grant.PrepareAsync(request, ct);
/// </code></example>
public sealed class ExtensionGrant<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Exact, case-sensitive extension name or URI.</summary>
    public required GrantType Type { get; init; }
    /// <summary>Form fields that may occur at most once, in addition to standard request fields.</summary>
    public ImmutableArray<string> SingletonParameters { get; init; } = [];
    /// <summary>Require a secret unless the application explicitly supports public clients.</summary>
    public bool RequireClientAuthentication { get; init; } = true;
    /// <summary>Optional alternative to Basic and posted credentials. Verify the client and return the method actually checked.</summary>
    public Func<GrantInput, IClientService<TClient, TUser>, CancellationToken, Task<AuthenticatedClient<TClient>>>? AuthenticateClientAsync { get; init; }
    /// <summary>Enable ID token preparation for OpenID requests before the commit.</summary>
    public bool IssuesIdToken { get; init; }
    /// <summary>Optional issued_token_type response field.</summary>
    public string? IssuedTokenType { get; init; }
    /// <summary>Reject missing services at construction and after dynamic resolution.</summary>
    public Action<AuthorizationServices<TClient, TUser>>? ValidateServices { get; init; }
    /// <summary>Authorize the request and propose the issuance without consuming credentials or saving tokens.</summary>
    public required Func<GrantRequest<TClient, TUser>, CancellationToken, Task<GrantIssuance<TClient, TUser>>> PrepareAsync { get; init; }
}

/// <summary>Verified caller and request data for one invocation of an extension grant.</summary>
/// <example><code>
/// static Task&lt;GrantIssuance&lt;IClient, IUser&gt;&gt; PrepareAsync(
///     ExtensionGrant&lt;IClient, IUser&gt; grant, GrantRequest&lt;IClient, IUser&gt; request, CancellationToken ct) =&gt;
///     grant.PrepareAsync(request, ct);
/// </code></example>
public sealed class GrantRequest<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    internal GrantRequest() { }
    /// <summary>Client and method actually checked.</summary>
    public required AuthenticatedClient<TClient> Caller { get; init; }
    /// <summary>Resolved services for this request only.</summary>
    public required AuthorizationServices<TClient, TUser> Services { get; init; }
    /// <summary>Permissions requested before policy resolution.</summary>
    public Scope? Scope { get; init; }
    /// <summary>Proof binding that the issued token must carry.</summary>
    public TokenConfirmation? Confirmation { get; init; }
    /// <summary>Borrowed HTTP request and decoded extension fields.</summary>
    public required GrantInput Input { get; init; }
    /// <summary>The server's issuance clock and size limit. Enable refresh explicitly in a copy when appropriate.</summary>
    public GrantSettings Settings { get; internal init; } = new();
}

/// <summary>Extension grant parameters before client authentication. Never log the request or credentials.</summary>
/// <example><code>
/// static bool HasDuplicate(GrantInput input, string name) =&gt; input.Values(name).Skip(1).Any();
/// </code></example>
public sealed class GrantInput
{
    private readonly HttpRequestMessage request;
    private readonly IReadOnlyList<KeyValuePair<string, string>> fields;
    internal GrantInput(HttpRequestMessage request, IReadOnlyList<KeyValuePair<string, string>> fields)
    {
        this.request = request;
        this.fields = fields;
    }
    /// <summary>Borrow the request during authentication or preparation. The body has already been read.</summary>
    public HttpRequestMessage BorrowRequest() => request;
    /// <summary>Read all values for an extension parameter as confidential data.</summary>
    public IEnumerable<Secret> Values(string name)
    {
        foreach (var pair in fields)
        {
            if (pair.Key != name) continue;
            if (pair.Value == Secret.Placeholder) throw new OAuth2Exception(ErrorCode.InvalidRequest);
            yield return new(pair.Value);
        }
    }
}

/// <summary>Proposed token and the atomic operation that persists it. The server prepares any ID token first.</summary>
/// <example><code>
/// static Task&lt;GrantIssuance&lt;IClient, IUser&gt;&gt; PrepareAsync(
///     ExtensionGrant&lt;IClient, IUser&gt; grant, GrantRequest&lt;IClient, IUser&gt; request, CancellationToken ct) =&gt;
///     grant.PrepareAsync(request, ct);
/// </code></example>
public sealed class GrantIssuance<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Proposed credentials with final scope, binding, lifetime and subject.</summary>
    public required IssuedToken<TClient, TUser> Token { get; init; }
    /// <summary>Store the proposed issuance and consume any single-use credentials in one operation. Return the persisted issuance.</summary>
    public required Func<CancellationToken, Task<IssuedToken<TClient, TUser>>> CommitAsync { get; init; }
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    private readonly Dictionary<string, ExtensionGrant<TClient, TUser>> extensions = new(StringComparer.Ordinal);
    private void RegisterExtensions(ImmutableArray<ExtensionGrant<TClient, TUser>> grants)
    {
        if (grants.IsDefault) throw new ArgumentException("Missing grant collection.", nameof(grants));
        foreach (var grant in grants)
        {
            if (grant == null || grant.Type == default || grant.Type.IsKnown || grant.PrepareAsync == null ||
                grant.SingletonParameters.IsDefault || grant.SingletonParameters.Any(string.IsNullOrEmpty) ||
                grant.IssuedTokenType is { Length: 0 } || !extensions.TryAdd(grant.Type.ToString(), grant))
                throw new ArgumentException("Invalid, built-in or duplicate extension grant.", nameof(grants));
        }
    }

    private async Task<HttpResponseMessage> ExtensionAsync(ExtensionGrant<TClient, TUser> grant, GrantRequest<TClient, TUser> request, CancellationToken cancellationToken)
    {
        var proposal = await grant.PrepareAsync(request, cancellationToken).ConfigureAwait(false);
        var token = proposal.Token.Token;
        if (token.Client.Id != request.Caller.Client.Id || token.Confirmation != request.Confirmation ||
            token.AccessToken.Expose().Length == 0 || Encoding.UTF8.GetByteCount(token.AccessToken.Expose()) > options.MaxAccessTokenBytes ||
            proposal.Token is IssuedToken<TClient, TUser>.WithRefresh pair && (token.User == null || token.Actor != null || pair.Refresh.Credential.Expose().Length == 0))
            throw new OAuth2Exception(ErrorCode.ServerError);
        var before = Basis(token);
        var id = grant.IssuesIdToken ? await PrepareAsync(request.Services, token, token.Nonce, false, cancellationToken).ConfigureAwait(false) : null;
        if (before != Basis(token)) throw new OAuth2Exception(ErrorCode.ServerError);
        cancellationToken.ThrowIfCancellationRequested();
        var saved = await proposal.CommitAsync(cancellationToken).ConfigureAwait(false);
        await ClientCredentialsGrant.VerifySavedAsync(request.Services.Tokens, proposal.Token, saved, options, cancellationToken).ConfigureAwait(false);
        if (grant.IssuesIdToken && (before != Basis(saved.Token) || token.Nonce != saved.Token.Nonce))
            id = await PrepareAsync(request.Services, saved.Token, saved.Token.Nonce, false, cancellationToken).ConfigureAwait(false);
        return TokenResponse(saved, id, grant.IssuedTokenType);
    }
}
