using Microsoft.Extensions.Logging;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Checks an RFC 8707 target after scope acceptance. Return false to refuse issuance.</summary>
/// <param name="client">Authenticated registration.</param>
/// <param name="user">Resource owner or null for machine credentials.</param>
/// <param name="resource">One absolute URI in its original spelling, or null when omitted.</param>
/// <param name="scope">Accepted scope or null when absent.</param>
/// <param name="grantType">Grant requesting access.</param>
/// <param name="cancellationToken">Request cancellation.</param>
public delegate Task<bool> ResourcePolicy<TClient, TUser>(TClient client, TUser? user, string? resource, Scope? scope, GrantType grantType, CancellationToken cancellationToken = default) where TClient : class, IClient where TUser : class, IUser;

/// <summary>Services for one authorization context. Reuse service instances across requests.</summary>
public sealed class AuthorizationServices<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Client registration and credential checks.</summary>
    public required IClientService<TClient, TUser> Clients { get; init; }
    /// <summary>Durable access and refresh credential storage.</summary>
    public required ITokenStore<TClient, TUser> Tokens { get; init; }
    /// <summary>Scope and lifetime policy.</summary>
    public required ITokenPolicy<TClient, TUser> Policy { get; init; }
    /// <summary>Creates credentials independently of persistence.</summary>
    public required ITokenGenerator<TClient, TUser> Generator { get; init; }
    /// <summary>Scope vocabulary for this context. Null inherits the server setting.</summary>
    public Scope? ScopesSupported { get; init; }

    /// <summary>Exact issuer identifier advertised to resource servers.</summary>
    public Uri? Issuer { get; init; }
    /// <summary>Runs after a rotated credential revokes its family. Notification failures do not undo revocation.</summary>
    public Func<RotatedOutRevocationEvent<TClient, TUser>, CancellationToken, Task>? OnRotatedOutRevocationAsync { get; init; }
    /// <summary>Restricts introspection of the resolved kind regardless of hint. A refresh lookup can carry an empty access credential. Defaults to any confidential caller.</summary>
    public Func<TClient, IssuedToken<TClient, TUser>, CancellationToken, Task<bool>>? CanIntrospectAsync { get; init; }
    /// <summary>Supplies extra claims for an active token. Cannot overwrite computed fields or invent a sender binding or actor.</summary>
    public Func<IssuedToken<TClient, TUser>, CancellationToken, Task<JsonObject>>? IntrospectionClaimsAsync { get; init; }
    /// <summary>Trusted absolute public token endpoint for DPoP. Never derive this address from untrusted request headers.</summary>
    public Uri? TokenEndpoint { get; init; }
    /// <summary>Checks one RFC 8707 target for grants accepting resource indicators. Null disables the extension.</summary>
    public ResourcePolicy<TClient, TUser>? AcceptResourceAsync { get; init; }
    internal void Validate(bool proof)
    {
        ArgumentNullException.ThrowIfNull(Clients);
        ArgumentNullException.ThrowIfNull(Tokens);
        ArgumentNullException.ThrowIfNull(Policy);
        ArgumentNullException.ThrowIfNull(Generator);
        if (Issuer != null && (!EndpointHttp.Safe(Issuer, false) || Issuer.Query.Length != 0)) throw new ArgumentException("Invalid issuer address.");
        if (proof && (TokenEndpoint == null || !EndpointHttp.Safe(TokenEndpoint, false))) throw new ArgumentException("Proof verification requires a trusted token endpoint.");
    }
}

/// <summary>Confidential machine clients exchanging credentials for access tokens. Never issues refresh tokens.</summary>
public sealed class ClientCredentialsGrant
{
    internal static async Task<IssuedToken<TClient, TUser>> IssueAsync<TClient, TUser>(AuthorizationServices<TClient, TUser> services, TClient client, Scope? requested, IReadOnlyList<KeyValuePair<string, string>> form, TokenConfirmation? binding, AuthorizationServerOptions<TClient, TUser> options, CancellationToken cancellationToken)
        where TClient : class, IClient where TUser : class, IUser
    {
        var user = await services.Clients.GetUserAsync(client, cancellationToken).ConfigureAwait(false);
        _ = Subjects.Resolve(client, user);
        var scope = await services.Policy.AcceptedScopeAsync(client, user, requested, cancellationToken).ConfigureAwait(false) switch
        {
            ScopeDecision.Accept => requested,
            ScopeDecision.Grant grant => grant.Scope,
            _ => throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = requested == null ? "scope required" : "invalid scope" })
        };
        string? resource = null;
        if (services.AcceptResourceAsync != null)
        {
            foreach (var pair in form)
            {
                if (pair.Key != "resource") continue;
                if (resource != null) throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
                resource = ResourceIndicator.Parse(pair.Value);
            }
            if (!await services.AcceptResourceAsync(client, user, resource, scope, GrantType.ClientCredentials, cancellationToken).ConfigureAwait(false))
                throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });
        }
        var expires = await services.Policy.AccessTokenExpiresAtAsync(client, user, scope, cancellationToken).ConfigureAwait(false);
        var credential = await services.Generator.GenerateAccessTokenAsync(new(client, user) { Scope = scope, ExpiresAt = expires, Resource = resource, Extensions = new(Confirmation: binding) }, cancellationToken).ConfigureAwait(false);
        var length = Encoding.UTF8.GetByteCount(credential.Expose());
        if (length == 0 || length > options.MaxAccessTokenBytes)
            throw new OAuth2Exception(ErrorCode.ServerError);
        var token = new Token<TClient, TUser>(credential, client, user) { Scope = scope, AccessTokenExpiresAt = expires, Resource = resource, Confirmation = binding };
        cancellationToken.ThrowIfCancellationRequested();
        var saved = await services.Tokens.SaveAsync(token, cancellationToken).ConfigureAwait(false);
        await VerifySavedAsync(services.Tokens, token, saved, options, cancellationToken).ConfigureAwait(false);
        return new IssuedToken<TClient, TUser>.Access(saved);
    }

    private static readonly Action<ILogger, string, Exception?> CleanupFailed = LoggerMessage.Define<string>(LogLevel.Error, new EventId(2, "CleanupFailure"), "Token cleanup failed with {ErrorType}");

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Cleanup cannot replace the original failure.")]
    internal static async Task VerifySavedAsync<TClient, TUser>(ITokenStore<TClient, TUser> store, Token<TClient, TUser> expected, Token<TClient, TUser> saved, AuthorizationServerOptions<TClient, TUser> options, CancellationToken cancellationToken)
        where TClient : class, IClient where TUser : class, IUser
    {
        bool Preserved(Token<TClient, TUser>? actual) => actual != null && actual.Resource == expected.Resource && actual.Confirmation == expected.Confirmation &&
            actual.Client.Id == expected.Client.Id && actual.User?.Id == expected.User?.Id && actual.Scope == expected.Scope &&
            actual.AccessTokenExpiresAt?.ToUnixTimeMilliseconds() == expected.AccessTokenExpiresAt?.ToUnixTimeMilliseconds() &&
            expected.AccessToken.Matches(actual.AccessToken);
        var value = expected.AccessToken.Expose();
        try
        {
            if (!Preserved(saved)) throw new OAuth2Exception(ErrorCode.ServerError);
            if (expected.Confirmation != null || expected.Resource != null)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5), options.Clock);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancellationToken);
                var stored = await store.GetTokenAsync(value, linked.Token).WaitAsync(linked.Token).ConfigureAwait(false);
                if (!Preserved(stored)) throw new OAuth2Exception(ErrorCode.ServerError);
            }
        }
        catch (Exception failure)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5), options.Clock);
                await store.RevokeAsync(value, TokenTypeHint.AccessToken, timeout.Token).WaitAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (Exception cleanup)
            {
                options.Report(CleanupFailed, cleanup);
            }
            cancellationToken.ThrowIfCancellationRequested();
            throw new OAuth2Exception(ErrorCode.ServerError, new() { Cause = failure });
        }
    }
}

/// <summary>Authorization server configuration. Supply either a fixed service set or one request resolver.</summary>
public sealed class AuthorizationServerOptions<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Application services shared by all requests.</summary>
    public AuthorizationServices<TClient, TUser>? Services { get; init; }
    /// <summary>Resolve exactly once per endpoint request. Throw an OAuth2Exception for an unknown context.</summary>
    public Func<HttpRequestMessage, CancellationToken, Task<AuthorizationServices<TClient, TUser>>>? Resolve { get; init; }
    /// <summary>Enables the client_credentials grant when supplied.</summary>
    public ClientCredentialsGrant? ClientCredentials { get; init; }
    /// <summary>Issuer vocabulary. Null leaves scope checks to the policy. DefaultTokenPolicy grants every requested scope.</summary>
    public Scope? ScopesSupported { get; init; }
    /// <summary>Proof, replay and nonce checks for the public token endpoint.</summary>
    public DpopVerifier? ProofVerifier { get; init; }
    /// <summary>Receives server failure categories. Exception messages and request values are excluded to protect secrets.</summary>
    public ILogger? Logger { get; init; }
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Diagnostics must not change protocol outcomes.")]
    internal void Report(Action<ILogger, string, Exception?> log, Exception error)
    {
        try { if (Logger != null) log(Logger, error.GetType().Name, null); }
        catch (Exception) { /* Ignore a failed logging provider. */ }
    }
    /// <summary>Clock for computing response lifetimes.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Printable ASCII realm for Basic challenges.</summary>
    public string Realm { get; init; } = ProtocolDefaults.Realm;
    /// <summary>Maximum form body length in bytes.</summary>
    public int MaxBodyBytes { get; init; } = ProtocolDefaults.MaxRequestBodyBytes;
    /// <summary>Maximum UTF-8 length of an access credential.</summary>
    public int MaxAccessTokenBytes { get; init; } = ProtocolDefaults.MaxAccessTokenBytes;
}

/// <summary>OAuth authorization endpoints operating on HTTP messages. Callers dispose the returned responses.</summary>
public sealed partial class AuthorizationServer<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    private readonly AuthorizationServerOptions<TClient, TUser> options;
    private readonly string realm;
    private static readonly Action<ILogger, string, Exception?> LogFailure = LoggerMessage.Define<string>(
        LogLevel.Error, new EventId(1, "EndpointFailure"), "OAuth endpoint failed with {ErrorType}");

    /// <summary>Checks the service source, limits, challenge realm and installed grants.</summary>
    public AuthorizationServer(AuthorizationServerOptions<TClient, TUser> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if ((options.Services == null) == (options.Resolve == null)) throw new ArgumentException("Specify one service source.", nameof(options));
        ArgumentNullException.ThrowIfNull(options.Clock);
        if (options.MaxBodyBytes < 1 || options.MaxAccessTokenBytes < 1 || options.Realm == null || options.Realm.Any(c => c is < ' ' or > '~'))
            throw new ArgumentException("Invalid endpoint limits or realm.", nameof(options));
        options.Services?.Validate(options.ProofVerifier != null);
        realm = options.Realm.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
        this.options = options;
    }

    private async Task<AuthorizationServices<TClient, TUser>> ResolveAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (options.Services != null) return options.Services;
        var services = await options.Resolve!(request, cancellationToken).ConfigureAwait(false);
        services.Validate(options.ProofVerifier != null);
        return services;
    }

    private static OAuth2Exception Invalid(string message) => new(ErrorCode.InvalidRequest, new() { Message = message });

    private static string? Single(IReadOnlyList<KeyValuePair<string, string>> form, string name)
    {
        string? result = null;
        foreach (var pair in form)
        {
            if (pair.Key != name) continue;
            if (result != null) throw Invalid(name + " parameter must not be repeated");
            result = pair.Value;
        }
        return result;
    }

    private async Task<IReadOnlyList<KeyValuePair<string, string>>> ReadFormAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Method != HttpMethod.Post) throw Invalid("method must be POST");
        if (request.Content is not { } content || !string.Equals(content.Headers.ContentType?.MediaType, "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
            throw Invalid("content-type header must be application/x-www-form-urlencoded");
        OAuth2Exception TooLarge() => new(ErrorCode.InvalidRequest, new() { OversizedRequest = true, Message = FormattableString.Invariant($"request body exceeds {options.MaxBodyBytes} bytes") });
        if (content.Headers.ContentLength > options.MaxBodyBytes) throw TooLarge();
        try
        {
            await content.LoadIntoBufferAsync(options.MaxBodyBytes, cancellationToken).ConfigureAwait(false);
            var bytes = await content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            if (bytes.Length > options.MaxBodyBytes) throw TooLarge();
            var form = ProtocolText.DecodeForm(bytes);
            Single(form, "client_id");
            Single(form, "client_secret");
            return form;
        }
        catch (HttpRequestException e) when (e.HttpRequestError == HttpRequestError.ConfigurationLimitExceeded) { throw TooLarge(); }
        catch (Exception e) when (e is IOException or HttpRequestException or FormatException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw Invalid("request body could not be read");
        }
    }

    private static HttpResponseMessage NoStore(HttpResponseMessage message)
    {
        message.Headers.CacheControl = new() { NoStore = true };
        message.Headers.Pragma.Clear();
        message.Headers.Pragma.Add(new NameValueHeaderValue("no-cache"));
        return message;
    }

    private HttpResponseMessage AuthenticationError(HttpRequestMessage request, Exception exception, CancellationToken cancellationToken)
    {
        var error = OAuth2Exception.FromException(exception, cancellationToken);
        if (error.Status >= 500) options.Report(LogFailure, exception);
        var response = error.ToOAuth2Response();
        if (response.StatusCode == HttpStatusCode.Unauthorized && request.Headers.Contains("Authorization"))
        {
            response.Headers.Remove("WWW-Authenticate");
            response.Headers.WwwAuthenticate.Add(new AuthenticationHeaderValue("Basic", $"realm=\"{realm}\""));
        }
        return NoStore(response);
    }

    private HttpResponseMessage TokenResponse(IssuedToken<TClient, TUser> issued)
    {
        var token = issued.Token;
        var body = new JsonObject { ["token_type"] = token.Confirmation == null ? "Bearer" : "DPoP", ["access_token"] = token.AccessToken.Expose() };
        if (token.AccessTokenExpiresAt is { } expiry) body["expires_in"] = (long)Math.Floor((expiry.ToUnixTimeMilliseconds() - options.Clock.GetUtcNow().ToUnixTimeMilliseconds()) / 1000d + 0.5);
        if (token.Scope is { Tokens.Count: > 0 }) body["scope"] = token.Scope.ToString();
        if (issued is IssuedToken<TClient, TUser>.WithRefresh pair) body["refresh_token"] = pair.Refresh.Credential.Expose();
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(Encoding.UTF8.GetBytes(body.ToJsonString())) };
        response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
        return NoStore(response);
    }

    /// <summary>Handles a token POST, including service resolution, authentication, authorization, issuance and error conversion.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "HTTP boundary propagates request cancellation and maps all endpoint failures.")]
    public async Task<HttpResponseMessage> HandleTokenRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            var form = await ReadFormAsync(request, cancellationToken).ConfigureAwait(false);
            var type = Single(form, "grant_type");
            if (type == "client_credentials" && options.ClientCredentials != null) Single(form, "scope");
            var services = await ResolveAsync(request, cancellationToken).ConfigureAwait(false);
            if (type == null) throw Invalid("grant_type parameter required");
            if (type != "client_credentials" || options.ClientCredentials == null) throw new OAuth2Exception(ErrorCode.UnsupportedGrantType, new() { Message = "invalid grant_type" });
            var client = (await ClientCredentials.Extract(request, form).AuthenticateAsync(services.Clients, cancellationToken: cancellationToken).ConfigureAwait(false)).Client;
            if (!client.Grants.Contains(GrantType.ClientCredentials)) throw new OAuth2Exception(ErrorCode.UnauthorizedClient, new() { Message = "client is not authorized to use the client_credentials grant type" });
            Scope? scope;
            try { scope = Single(form, "scope") is { Length: > 0 } text ? Scope.Parse(text) : null; }
            catch (FormatException) { throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "invalid scope" }); }
            if (scope != null && (services.ScopesSupported ?? options.ScopesSupported) is { } vocabulary && !vocabulary.Contains(scope))
                throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "unsupported scope: " + scope.Tokens.First(name => !vocabulary.Tokens.Contains(name)) });
            TokenConfirmation? binding = null;
            if (options.ProofVerifier != null)
            {
                var proof = await options.ProofVerifier.VerifyAsync(request, new(HttpMethod.Post, services.TokenEndpoint!), client, cancellationToken).ConfigureAwait(false);
                if (proof != null) binding = new(proof.Thumbprint);
                else if (client.DPoPBoundAccessTokens) throw new OAuth2Exception(ErrorCode.InvalidDPoPProof, new() { Message = "DPoP proof required" });
            }
            else if (client.DPoPBoundAccessTokens) throw new OAuth2Exception(ErrorCode.ServerError);
            var issued = await ClientCredentialsGrant.IssueAsync(services, client, scope, form, binding, options, cancellationToken).ConfigureAwait(false);
            return TokenResponse(issued);
        }
        catch (Exception error) { return AuthenticationError(request, error, cancellationToken); }
    }
}
