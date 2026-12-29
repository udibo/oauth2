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
/// <example><code>
/// static ResourcePolicy&lt;IClient, IUser&gt; NotesOnly() =&gt;
///     (client, user, resource, scope, grant, ct) =&gt; Task.FromResult(resource == "https://api.example/notes");
/// </code></example>
public delegate Task<bool> ResourcePolicy<TClient, TUser>(TClient client, TUser? user, string? resource, Scope? scope, GrantType grantType, CancellationToken cancellationToken = default) where TClient : class, IClient where TUser : class, IUser;

/// <summary>Services for one authorization context. Reuse service instances across requests.</summary>
/// <example><code>
/// static AuthorizationServerOptions&lt;IClient, IUser&gt; MachineClients(AuthorizationServices&lt;IClient, IUser&gt; services) =&gt;
///     new() { Services = services, ClientCredentials = new ClientCredentialsGrant() };
/// </code></example>
public sealed class AuthorizationServices<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Client registration and credential checks.</summary>
    public required IClientService<TClient, TUser> Clients { get; init; }
    /// <summary>User credentials service required by the legacy password grant.</summary>
    public IUserService<TUser>? Users { get; init; }
    /// <summary>Device service shared with the verification page.</summary>
    public IDeviceAuthorizationService<TClient, TUser>? Devices { get; init; }
    /// <summary>Trusted public URL at which a person enters a user code.</summary>
    public Uri? VerificationUri { get; init; }
    /// <summary>Durable access and refresh credential storage.</summary>
    public required ITokenStore<TClient, TUser> Tokens { get; init; }
    /// <summary>Scope and lifetime policy.</summary>
    public required ITokenPolicy<TClient, TUser> Policy { get; init; }
    /// <summary>Creates credentials independently of persistence.</summary>
    public required ITokenGenerator<TClient, TUser> Generator { get; init; }
    /// <summary>Code service paired with the token store's atomic code exchange.</summary>
    public IAuthorizationCodeService<TClient, TUser>? Codes { get; init; }
    /// <summary>Authenticates a validated authorization request. Return null to deny it.</summary>
    public Func<HttpRequestMessage, AuthorizeAuthenticationRequest<TClient>, CancellationToken, Task<LoginResult<TUser>?>>? AuthenticateUserAsync { get; init; }
    /// <summary>Requests consent for the accepted scope, including the verified actor when present.</summary>
    public Func<AuthorizeAuthenticationRequest<TClient>, LoginResult<TUser>, Scope?, CancellationToken, Task<ConsentResult>>? HandleConsentAsync { get; init; }
    /// <summary>Observes a replay after family revocation. Receives no credentials.</summary>
    public Func<TokenReuseEvent<TClient, TUser>, CancellationToken, Task>? OnTokenReuseAsync { get; init; }
    /// <summary>Builds an optional ID token before a grant commits. Failures leave the credential claimable.</summary>
    public Func<Token<TClient, TUser>, CancellationToken, Task<Secret?>>? PrepareIdTokenAsync { get; init; }
    /// <summary>Reports a successful replay revocation using a SHA-256 code digest and the authenticated registration.</summary>
    public Func<string, TClient, CancellationToken, Task>? OnCodeReuseAsync { get; init; }
    /// <summary>Public endpoints advertised in metadata. Omitted URLs use the issuer and standard paths.</summary>
    public AuthorizationServerEndpoints Endpoints { get; init; } = new();
    /// <summary>Scope vocabulary for this context. Null inherits the server setting.</summary>
    public Scope? ScopesSupported { get; init; }
    /// <summary>Claim names supported by the deployment.</summary>
    public System.Collections.Immutable.ImmutableArray<string>? ClaimsSupported { get; init; }

    /// <summary>Exact issuer identifier advertised to resource servers.</summary>
    public Uri? Issuer { get; init; }
    /// <summary>Current and retired OIDC keys for this request. A resolver can supply a new snapshot on rotation.</summary>
    public SigningKeys? SigningKeys { get; init; }
    /// <summary>Runs after a rotated credential revokes its family. Notification failures do not undo revocation.</summary>
    public Func<RotatedOutRevocationEvent<TClient, TUser>, CancellationToken, Task>? OnRotatedOutRevocationAsync { get; init; }
    /// <summary>Restricts introspection of the resolved kind regardless of hint. A refresh lookup can carry an empty access credential. Defaults to any confidential caller.</summary>
    public Func<TClient, IssuedToken<TClient, TUser>, CancellationToken, Task<bool>>? CanIntrospectAsync { get; init; }
    /// <summary>Supplies extra claims for an active token. Cannot overwrite computed fields or invent a sender binding or actor.</summary>
    public Func<IssuedToken<TClient, TUser>, CancellationToken, Task<JsonObject>>? IntrospectionClaimsAsync { get; init; }
    /// <summary>Trusted absolute public token endpoint for DPoP. Never derive this address from untrusted request headers.</summary>
    public Uri? TokenEndpoint { get; init; }
    /// <summary>External URL for UserInfo proofs. Defaults to the issuer followed by /userinfo. Configure one of these when serving UserInfo with DPoP.</summary>
    public Uri? UserInfoEndpoint { get; init; }
    /// <summary>Checks one RFC 8707 target for grants accepting resource indicators. Null disables the extension.</summary>
    public ResourcePolicy<TClient, TUser>? AcceptResourceAsync { get; init; }
    /// <summary>Whether this resolved service set has an OpenID Connect signing key provider.</summary>
    public bool OidcEnabled => SigningKeys != null;

    /// <summary>Return explicit addresses or their issuer-relative defaults. A resolved address does not enable a grant.
    /// Use server metadata for the list of advertised endpoints.</summary>
    public AuthorizationServerEndpoints ResolveEndpoints() => new()
    {
        Authorization = Address(ServerEndpoint.Authorization, Endpoints.Authorization),
        Token = ProofTokenEndpoint,
        Revocation = Address(ServerEndpoint.Revocation, Endpoints.Revocation),
        Introspection = Address(ServerEndpoint.Introspection, Endpoints.Introspection),
        DeviceAuthorization = Address(ServerEndpoint.DeviceAuthorization, Endpoints.DeviceAuthorization),
        Jwks = Address(ServerEndpoint.Jwks, Endpoints.Jwks),
        UserInfo = ProofUserInfoEndpoint,
        EndSession = Address(ServerEndpoint.EndSession, Endpoints.EndSession)
    };

    internal Uri? Address(ServerEndpoint endpoint, Uri? configured) => configured ?? (Issuer == null ? null : new Uri(Issuer.OriginalString.TrimEnd('/') + endpoint.Path));
    internal Uri? ProofTokenEndpoint => Address(ServerEndpoint.Token, Endpoints.Token ?? TokenEndpoint);
    internal Uri? ProofUserInfoEndpoint => Address(ServerEndpoint.UserInfo, Endpoints.UserInfo ?? UserInfoEndpoint);
    internal void Validate(AuthorizationServerOptions<TClient, TUser> options)
    {
        if (options.DeviceCode != null && (Devices == null || Tokens is not IDeviceCodeTokenStore<TClient, TUser> || VerificationUri == null || !EndpointHttp.Safe(VerificationUri, false))) throw new ArgumentException("The device grant requires Devices, an atomic IDeviceCodeTokenStore and a safe verification URL.");
        foreach (var grant in options.ExtraGrants) grant.ValidateServices?.Invoke(this);
        if (options.Password != null && Users == null) throw new ArgumentException("The password grant requires a user service.");
        ArgumentNullException.ThrowIfNull(Endpoints);
        Endpoints.Validate(false);
        if (TokenEndpoint != null && !EndpointHttp.Safe(TokenEndpoint, false)) throw new ArgumentException("Invalid token endpoint.");
        if (Endpoints.Token != null && TokenEndpoint != null && Endpoints.Token.OriginalString != TokenEndpoint.OriginalString ||
            Endpoints.UserInfo != null && UserInfoEndpoint != null && Endpoints.UserInfo.OriginalString != UserInfoEndpoint.OriginalString)
            throw new ArgumentException("Conflicting public endpoints.");
        if (ClaimsSupported is { } claims && (claims.IsDefault || claims.Any(string.IsNullOrEmpty))) throw new ArgumentException("Invalid claim names.");
        ArgumentNullException.ThrowIfNull(Clients);
        ArgumentNullException.ThrowIfNull(Tokens);
        ArgumentNullException.ThrowIfNull(Policy);
        ArgumentNullException.ThrowIfNull(Generator);
        if (options.RequireOidc && SigningKeys == null) throw new ArgumentException("OpenID Connect requires signing keys.");
        if (SigningKeys != null && PrepareIdTokenAsync != null) throw new ArgumentException("Specify signing keys or a custom ID token preparer.");
        if (options.TokenExchange?.ResourceIndicators == true && AcceptResourceAsync == null) throw new ArgumentException("Token exchange resource indicators require a resource policy.");
        if (options.RefreshToken != null && Tokens is not IRefreshTokenStore<TClient, TUser>) throw new ArgumentException("The refresh grant requires an atomic IRefreshTokenStore.");
        if (options.AuthorizationCode != null && (Codes == null || Tokens is not IAuthorizationCodeTokenStore<TClient, TUser>))
            throw new ArgumentException("The authorization code grant requires Codes and an atomic IAuthorizationCodeTokenStore.");
        if (UserInfoEndpoint != null && (!EndpointHttp.Safe(UserInfoEndpoint, false) || UserInfoEndpoint.Query.Length != 0)) throw new ArgumentException("Invalid UserInfo endpoint.");
        if (Issuer != null && (!EndpointHttp.Safe(Issuer, false) || Issuer.Query.Length != 0)) throw new ArgumentException("Invalid issuer address.");
        if (options.ProofVerifier != null && (ProofTokenEndpoint == null || !EndpointHttp.Safe(ProofTokenEndpoint, false) || ProofTokenEndpoint.Query.Length != 0)) throw new ArgumentException("Proof verification requires a trusted token endpoint.");
    }
}

/// <summary>Confidential machine clients exchanging credentials for access tokens. Never issues refresh tokens.</summary>
/// <example><code>
/// static AuthorizationServerOptions&lt;IClient, IUser&gt; MachineClients(AuthorizationServices&lt;IClient, IUser&gt; services) =&gt;
///     new() { Services = services, ClientCredentials = new ClientCredentialsGrant() };
/// </code></example>
public sealed class ClientCredentialsGrant
{
    internal static async Task<IssuedToken<TClient, TUser>> IssueAsync<TClient, TUser>(AuthorizationServices<TClient, TUser> services, TClient client, Scope? requested, IReadOnlyList<KeyValuePair<string, string>> form, TokenConfirmation? binding, AuthorizationServerOptions<TClient, TUser> options, CancellationToken cancellationToken)
        where TClient : class, IClient where TUser : class, IUser
    {
        var user = await services.Clients.GetUserAsync(client, cancellationToken).ConfigureAwait(false);
        _ = Subjects.Resolve(client, user);
        var scope = await Grants.AcceptScopeAsync(services.Policy, client, user, requested, cancellationToken).ConfigureAwait(false);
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
        await VerifySavedAsync(services.Tokens, new IssuedToken<TClient, TUser>.Access(token), new IssuedToken<TClient, TUser>.Access(saved), options, cancellationToken).ConfigureAwait(false);
        return new IssuedToken<TClient, TUser>.Access(saved);
    }

    private static readonly Action<ILogger, string, Exception?> CleanupFailed = LoggerMessage.Define<string>(LogLevel.Error, new EventId(2, "CleanupFailure"), "Token cleanup failed with {ErrorType}");
    private static readonly Action<ILogger, string, Exception?> TokenGone = LoggerMessage.Define<string>(LogLevel.Warning, new EventId(5, "IssuedTokenGone"), "A new token was gone when read back: it was revoked, as a replay does, or the token store lost it ({ErrorType})");

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Cleanup cannot replace the original failure.")]
    internal static async Task VerifySavedAsync<TClient, TUser>(ITokenStore<TClient, TUser> store, IssuedToken<TClient, TUser> issued, IssuedToken<TClient, TUser> committed, AuthorizationServerOptions<TClient, TUser> options, CancellationToken cancellationToken, bool replayCanRevoke = false)
        where TClient : class, IClient where TUser : class, IUser
    {
        var expected = issued.Token;
        var saved = committed.Token;
        var refresh = (issued as IssuedToken<TClient, TUser>.WithRefresh)?.Refresh;
        bool Preserved(Token<TClient, TUser>? actual, bool access = true) => actual != null &&
            actual.ExchangedFrom == expected.ExchangedFrom && actual.Resource == expected.Resource && actual.Confirmation == expected.Confirmation && actual.Actor == expected.Actor &&
            actual.Client.Id == expected.Client.Id && actual.User?.Id == expected.User?.Id && actual.Scope == expected.Scope &&
            actual.AuthenticationContext == expected.AuthenticationContext &&
            actual.AccessTokenExpiresAt?.ToUnixTimeMilliseconds() == expected.AccessTokenExpiresAt?.ToUnixTimeMilliseconds() &&
            (!access || expected.AccessToken.Matches(actual.AccessToken));
        bool SamePair(RefreshToken<TClient, TUser>? actual) => refresh == null ? actual == null :
            actual != null && (actual.RefreshScope == null || (refresh.RefreshScope ?? expected.Scope)?.Contains(actual.RefreshScope) == true) &&
            refresh.Credential.Matches(actual.Credential) && refresh.FamilyId == actual.FamilyId &&
            refresh.FamilyCreatedAt?.ToUnixTimeMilliseconds() == actual.FamilyCreatedAt?.ToUnixTimeMilliseconds() &&
            refresh.RefreshTokenExpiresAt?.ToUnixTimeMilliseconds() == actual.RefreshTokenExpiresAt?.ToUnixTimeMilliseconds() && Preserved(actual.Token, false);
        var value = expected.AccessToken.Expose();
        bool gone = false;
        try
        {
            if (!Preserved(saved) || !SamePair((committed as IssuedToken<TClient, TUser>.WithRefresh)?.Refresh)) throw new OAuth2Exception(ErrorCode.ServerError);
            if (expected.Confirmation != null || expected.Resource != null || expected.ExchangedFrom != null || expected.Actor != null)
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5), options.Clock);
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token, cancellationToken);
                var stored = await store.GetTokenAsync(value, linked.Token).WaitAsync(linked.Token).ConfigureAwait(false);
                var pair = refresh == null ? null : await store.GetRefreshTokenAsync(refresh.Credential.Expose(), linked.Token).WaitAsync(linked.Token).ConfigureAwait(false);
                var missing = stored == null || (refresh != null && pair == null);
                var changed = (stored != null && !Preserved(stored)) || (pair != null && !SamePair(pair));
                gone = missing && !changed;
                if (missing || changed) throw new OAuth2Exception(ErrorCode.ServerError);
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
            // A concurrent replay can revoke the committed token before the binding readback.
            if (gone && (replayCanRevoke || expected.Resource != null || expected.ExchangedFrom != null || expected.Actor != null))
            {
                options.Report(TokenGone, failure);
                throw new OAuth2Exception(ErrorCode.InvalidGrant, new() { Message = "grant was revoked" });
            }
            throw new OAuth2Exception(ErrorCode.ServerError, new() { Cause = failure });
        }
    }
}

/// <summary>Authorization server configuration. Supply either a fixed service set or one request resolver.</summary>
/// <example><code>
/// static AuthorizationServerOptions&lt;IClient, IUser&gt; MachineClients(AuthorizationServices&lt;IClient, IUser&gt; services) =&gt;
///     new() { Services = services, ClientCredentials = new ClientCredentialsGrant() };
/// </code></example>
public sealed class AuthorizationServerOptions<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Public suffix check for wildcard redirects. Null disables wildcard matching.</summary>
    public Func<string, bool>? IsPublicSuffix { get; init; }
    /// <summary>Supported interaction modes. The login hook implements any additional modes.</summary>
    public System.Collections.Immutable.ImmutableArray<string> PromptValuesSupported { get; init; } = ["none", "login", "consent"];
    /// <summary>Application services shared by all requests.</summary>
    public AuthorizationServices<TClient, TUser>? Services { get; init; }
    /// <summary>Resolve exactly once per endpoint request. Throw an OAuth2Exception for an unknown context.</summary>
    public Func<HttpRequestMessage, CancellationToken, Task<AuthorizationServices<TClient, TUser>>>? Resolve { get; init; }
    /// <summary>Enables authorization and single-use code exchange when supplied.</summary>
    public AuthorizationCodeGrant? AuthorizationCode { get; init; }
    /// <summary>Explicitly enable the legacy password grant. Disabled by default.</summary>
    public PasswordGrant? Password { get; init; }
    /// <summary>Opt in to RFC 8693 access token delegation.</summary>
    public TokenExchangeGrant<TClient, TUser>? TokenExchange { get; init; }
    /// <summary>Extension grants in discovery order. Built-in names are reserved.</summary>
    public System.Collections.Immutable.ImmutableArray<ExtensionGrant<TClient, TUser>> ExtraGrants { get; init; } = [];
    /// <summary>Enable device authorization and polling.</summary>
    public DeviceAuthorizationGrant? DeviceCode { get; init; }
    /// <summary>Enables refresh rotation and reuse detection.</summary>
    public RefreshTokenGrant? RefreshToken { get; init; }
    /// <summary>Enables the client_credentials grant when supplied.</summary>
    public ClientCredentialsGrant? ClientCredentials { get; init; }
    /// <summary>Issuer vocabulary. Null leaves scope checks to the policy. DefaultTokenPolicy grants every requested scope.</summary>
    public Scope? ScopesSupported { get; init; }
    /// <summary>Claim names supported by the deployment.</summary>
    public System.Collections.Immutable.ImmutableArray<string>? ClaimsSupported { get; init; }
    /// <summary>Cache-Control for both discovery documents. Defaults to no-store.</summary>
    public string DiscoveryCacheControl { get; init; } = ProtocolDefaults.DiscoveryCacheControl;
    /// <summary>Supported authentication classes advertised in OpenID metadata.</summary>
    public System.Collections.Immutable.ImmutableArray<string> AcrValuesSupported { get; init; } = [];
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
    /// <summary>Clock tolerance for UserInfo token expiry.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(ProtocolDefaults.ResourceServerClockSkew);
    /// <summary>Maximum UserInfo form body size.</summary>
    public int MaxTokenBodyBytes { get; init; } = ProtocolDefaults.MaxTokenBodyBytes;
    /// <summary>Use Problem Details for UserInfo authentication failures.</summary>
    public bool UserInfoProblemDetails { get; init; }
    /// <summary>Returns only profile claims authorized by the granted scopes. The server supplies sub and act.</summary>
    public Func<TUser, Scope?, AuthenticationContext?, CancellationToken, Task<JsonObject>>? UserClaimsAsync { get; init; }
    /// <summary>Printable ASCII realm for Basic challenges.</summary>
    public string Realm { get; init; } = ProtocolDefaults.Realm;
    /// <summary>Maximum form body length in bytes.</summary>
    public int MaxBodyBytes { get; init; } = ProtocolDefaults.MaxRequestBodyBytes;
    /// <summary>Maximum UTF-8 length of an access credential.</summary>
    public int MaxAccessTokenBytes { get; init; } = ProtocolDefaults.MaxAccessTokenBytes;
    /// <summary>Require signing keys during static validation and every dynamic resolution.</summary>
    public bool RequireOidc { get; init; }
    /// <summary>Ends the browser session. Null disables the end-session endpoint. A hint alone never authenticates a user.</summary>
    public Func<EndSessionContext<TClient>, CancellationToken, Task<EndSessionResult>>? EndSessionAsync { get; init; }
    /// <summary>Maximum encoded ID token length. An oversize ID token is omitted on refresh and refused on initial issuance.</summary>
    public int MaxIdTokenBytes { get; init; } = ProtocolDefaults.MaxIdTokenBytes;
}

/// <summary>OAuth authorization endpoints operating on HTTP messages. Callers dispose the returned responses.</summary>
/// <example>Use Udibo.OAuth2.Testing for the in-memory fixture.
/// <code run="true">
/// var issuer = new MemoryAuthorizationServer&lt;IClient, IUser&gt;(new());
/// AuthorizationServer&lt;IClient, IUser&gt; server = issuer.Server;
/// using var request = new HttpRequestMessage(HttpMethod.Get,
///     new Uri(issuer.Issuer, "/.well-known/oauth-authorization-server"));
/// using var response = await server.HandleMetadataRequestAsync(request);
/// response.EnsureSuccessStatusCode();
/// </code>
/// </example>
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
        if (options.MaxBodyBytes < 1 || options.MaxAccessTokenBytes < 1 || options.MaxIdTokenBytes < 1 || options.Realm == null || options.Realm.Any(c => c is < ' ' or > '~'))
            throw new ArgumentException("Invalid endpoint limits or realm.", nameof(options));
        RegisterExtensions(options.ExtraGrants);
        options.Services?.Validate(options);
        realm = options.Realm.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
        if (options.PromptValuesSupported.IsDefault || options.AcrValuesSupported.IsDefault || options.PromptValuesSupported.Concat(options.AcrValuesSupported).Any(value => string.IsNullOrEmpty(value) || value.Any(c => c is < '!' or > '~')))
            throw new ArgumentException("Invalid supported prompt value.", nameof(options));
        if (options.ClaimsSupported is { } claims && (claims.IsDefault || claims.Any(string.IsNullOrEmpty))) throw new ArgumentException("Invalid claim names.", nameof(options));
        if (!System.Net.Http.Headers.CacheControlHeaderValue.TryParse(options.DiscoveryCacheControl, out _)) throw new ArgumentException("Invalid metadata cache control.", nameof(options));
        this.options = options;
        userInfo = new(ResolveUserInfoAsync, new() { Realm = options.Realm, Clock = options.Clock, ProofVerifier = options.ProofVerifier, ClockSkew = options.ClockSkew, MaxTokenBodyBytes = options.MaxTokenBodyBytes, UseProblemDetails = options.UserInfoProblemDetails });
    }

    /// <summary>Cache-Control value for issuer discovery responses.</summary>
    public string DiscoveryCacheControl => options.DiscoveryCacheControl;

    /// <summary>Resolve the validated service set for a custom endpoint such as device verification.
    /// Resolve once and reuse the result for that request. Built-in endpoint handlers resolve their own services.</summary>
    public async Task<AuthorizationServices<TClient, TUser>> ResolveServicesAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (options.Services != null) return options.Services;
        var services = await options.Resolve!(request, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        if (services == null) throw new InvalidOperationException("The service resolver returned no services.");
        services.Validate(options);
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
        var form = await ReadBoundedFormAsync(content, cancellationToken).ConfigureAwait(false);
        Single(form, "client_id");
        Single(form, "client_secret");
        return form;
    }

    private async Task<IReadOnlyList<KeyValuePair<string, string>>> ReadBoundedFormAsync(HttpContent? content, CancellationToken cancellationToken)
    {
        if (content == null) return [];
        OAuth2Exception TooLarge() => new(ErrorCode.InvalidRequest, new() { OversizedRequest = true, Message = FormattableString.Invariant($"request body exceeds {options.MaxBodyBytes} bytes") });
        if (content.Headers.ContentLength > options.MaxBodyBytes) throw TooLarge();
        try
        {
            await content.LoadIntoBufferAsync(options.MaxBodyBytes, cancellationToken).ConfigureAwait(false);
            var bytes = await content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            if (bytes.Length > options.MaxBodyBytes) throw TooLarge();
            return ProtocolText.DecodeForm(bytes);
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

    private HttpResponseMessage EndpointError(Exception exception, CancellationToken cancellationToken)
    {
        var error = OAuth2Exception.FromException(exception, cancellationToken);
        if (error.Status >= 500) options.Report(LogFailure, exception);
        return error.ToOAuth2Response();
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

    /// <summary>Describes an already issued access or refresh pair without signing an ID token or saving anything.</summary>
    public TokenResponse BearerToken(IssuedToken<TClient, TUser> issued) => Describe(issued, null, null);

    private TokenResponse Describe(IssuedToken<TClient, TUser> issued, Secret? idToken, string? issuedType)
    {
        ArgumentNullException.ThrowIfNull(issued);
        var token = issued.Token;
        if (token.AccessToken.Expose().Length == 0 || Encoding.UTF8.GetByteCount(token.AccessToken.Expose()) > options.MaxAccessTokenBytes)
            throw new OAuth2Exception(ErrorCode.ServerError);
        return new(token.AccessToken, token.Confirmation == null ? TokenScheme.Bearer : TokenScheme.DPoP)
        {
            ExpiresIn = token.AccessTokenExpiresAt is { } expiry ? (long)Math.Floor((expiry.ToUnixTimeMilliseconds() - options.Clock.GetUtcNow().ToUnixTimeMilliseconds()) / 1000d + 0.5) : null,
            Scope = token.Scope is { Tokens.Count: > 0 } ? token.Scope : null,
            RefreshToken = issued is IssuedToken<TClient, TUser>.WithRefresh pair && pair.Refresh.Credential.Expose().Length != 0 ? pair.Refresh.Credential : null,
            IdToken = idToken,
            IssuedTokenType = issuedType
        };
    }

    /// <summary>Prepares a trusted grant response using the same resolved services as issuance. This helper neither validates the grant nor stores credentials.</summary>
    /// <remarks>Prepare before committing. Send only after a successful commit preserving the token and its claims. If the store changes the record, verify it and rebuild the response from the saved record.</remarks>
    public async Task<TokenResponse> CreateTokenResponseAsync(IssuedToken<TClient, TUser> issued, AuthorizationServices<TClient, TUser> services, GrantType grantType, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(issued);
        ArgumentNullException.ThrowIfNull(services);
        cancellationToken.ThrowIfCancellationRequested();
        services.Validate(options);
        if (grantType == default || !grantType.IsKnown && !extensions.ContainsKey(grantType.ToString()))
            throw new ArgumentException("Unknown grant type.", nameof(grantType));
        extensions.TryGetValue(grantType.ToString(), out var extra);
        var exchange = grantType == GrantType.TokenExchange;
        var identity = extra?.IssuesIdToken ?? (!exchange && grantType != GrantType.ClientCredentials);
        var refresh = grantType == GrantType.RefreshToken;
        var token = issued.Token;
        var id = identity ? await PrepareAsync(services, token, refresh ? null : token.Nonce, refresh, cancellationToken).ConfigureAwait(false) : null;
        return Describe(issued, id, exchange ? AccessType : extra?.IssuedTokenType);
    }

    private HttpResponseMessage TokenResponse(IssuedToken<TClient, TUser> issued, Secret? idToken = null, string? issuedType = null) =>
        Describe(issued, idToken, issuedType).ToHttpResponseMessage();

    /// <summary>Handles a token POST, including service resolution, authentication, authorization, issuance and error conversion.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "HTTP boundary propagates request cancellation and maps all endpoint failures.")]
    public async Task<HttpResponseMessage> HandleTokenRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = ServerEndpoint.Token;
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        try
        {
            var form = await ReadFormAsync(request, cancellationToken).ConfigureAwait(false);
            var type = Single(form, "grant_type");
            extensions.TryGetValue(type ?? string.Empty, out var extra);
            if (extra != null) foreach (var name in extra.SingletonParameters) Single(form, name);
            if (type == "client_credentials" && options.ClientCredentials != null) Single(form, "scope");
            bool codeGrant = type == "authorization_code" && options.AuthorizationCode != null;
            bool device = type == GrantType.DeviceCode.ToString() && options.DeviceCode != null;
            if (device) Single(form, "device_code");
            bool exchange = type == GrantType.TokenExchange.ToString() && options.TokenExchange != null;
            if (exchange) foreach (var name in ExchangeParameters) Single(form, name);
            bool password = type == "password" && options.Password != null;
            if (password) { Single(form, "username"); Single(form, "password"); Single(form, "scope"); }
            bool rotation = type == "refresh_token" && options.RefreshToken != null;
            if (rotation) { Single(form, "refresh_token"); Single(form, "scope"); }
            if (codeGrant)
            {
                Single(form, "code");
                Single(form, "code_verifier");
                Single(form, "redirect_uri");
            }
            var services = await ResolveServicesAsync(request, cancellationToken).ConfigureAwait(false);
            if (type == null) throw Invalid("grant_type parameter required");
            if (extra == null && !exchange && !device && !password && !rotation && !codeGrant && (type != "client_credentials" || options.ClientCredentials == null)) throw new OAuth2Exception(ErrorCode.UnsupportedGrantType, new() { Message = "invalid grant_type" });
            var input = extra == null ? null : new GrantInput(request, form);
            var caller = extra?.AuthenticateClientAsync is { } authenticate
                ? await authenticate(input!, services.Clients, cancellationToken).ConfigureAwait(false)
                : await ClientCredentials.Extract(request, form).ResolveAsync(services.Clients, extra?.RequireClientAuthentication ?? (!exchange || options.TokenExchange!.AllowPublicClientAsync == null) && !device && !password && !codeGrant && !rotation,
                    codeGrant && !options.AuthorizationCode!.RequireClientAuthentication && Single(form, "code_verifier") is { Length: > 0 }, cancellationToken).ConfigureAwait(false);
            if (extra?.RequireClientAuthentication == true && caller.Method == ClientAuthenticationMethod.None) throw new OAuth2Exception(ErrorCode.InvalidClient);
            var client = caller.Client;
            if (exchange && caller.Method == ClientAuthenticationMethod.None && (options.TokenExchange!.AllowPublicClientAsync == null || !await options.TokenExchange.AllowPublicClientAsync(client, cancellationToken).ConfigureAwait(false))) throw new OAuth2Exception(ErrorCode.InvalidClient, new() { Message = "client authentication failed" });
            if (!client.Grants.Contains(GrantType.Parse(type))) throw new OAuth2Exception(ErrorCode.UnauthorizedClient, new() { Message = $"client is not authorized to use the {type} grant type" });
            var scope = Grants.ParseScope(device ? form.FirstOrDefault(p => p.Key == "scope").Value : Single(form, "scope"));
            if (scope != null && (services.ScopesSupported ?? options.ScopesSupported) is { } vocabulary && !vocabulary.Contains(scope))
                throw new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "unsupported scope: " + scope.Tokens.First(name => !vocabulary.Tokens.Contains(name)) });
            TokenConfirmation? binding = null;
            if (options.ProofVerifier != null)
            {
                var proof = await options.ProofVerifier.VerifyAsync(request, new(HttpMethod.Post, services.ProofTokenEndpoint!), client, cancellationToken).ConfigureAwait(false);
                if (proof != null) binding = new(proof.Thumbprint);
                else if (client.DPoPBoundAccessTokens) throw new OAuth2Exception(ErrorCode.InvalidDPoPProof, new() { Message = "DPoP proof required" });
            }
            else if (client.DPoPBoundAccessTokens) throw new OAuth2Exception(ErrorCode.ServerError);
            if (extra != null) return await ExtensionAsync(extra, new() { Settings = new() { Clock = options.Clock, MaxAccessTokenBytes = options.MaxAccessTokenBytes }, Services = services, Caller = caller, Scope = scope, Confirmation = binding, Input = input! }, cancellationToken).ConfigureAwait(false);
            if (exchange) return await DelegateAsync(services, client, form, scope, binding, cancellationToken).ConfigureAwait(false);
            if (device) return await PollAsync(services, client, form, binding, cancellationToken).ConfigureAwait(false);
            if (password) return await PasswordAsync(services, client, form, scope, binding, cancellationToken).ConfigureAwait(false);
            if (rotation) return await RotateAsync(services, caller, form, scope, binding, cancellationToken).ConfigureAwait(false);
            if (codeGrant) return await ExchangeCodeAsync(services, caller, form, binding, cancellationToken).ConfigureAwait(false);
            var issued = await ClientCredentialsGrant.IssueAsync(services, client, scope, form, binding, options, cancellationToken).ConfigureAwait(false);
            return TokenResponse(issued);
        }
        catch (Exception error) { return AuthenticationError(request, error, cancellationToken); }
    }
}
