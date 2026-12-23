using System.Net;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Testing;

/// <summary>In-process transport restricted to one origin. No network fallback, cookies or redirects.</summary>
/// <example><code>
/// static HttpClient LocalClient(Uri origin, Func&lt;HttpRequestMessage, CancellationToken, Task&lt;HttpResponseMessage&gt;&gt; handler) =&gt;
///     new(new LocalHttpMessageHandler(origin, handler)) { BaseAddress = origin };
/// </code></example>
public sealed class LocalHttpMessageHandler : HttpMessageHandler
{
    private readonly string origin;
    private readonly Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle;

    /// <summary>Route same-origin requests to the supplied handler. The caller owns this transport.</summary>
    public LocalHttpMessageHandler(Uri issuer, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handle)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(handle);
        if (!EndpointHttp.Safe(issuer, true) || issuer.Query.Length != 0) throw new ArgumentException("Expected an HTTP issuer.", nameof(issuer));
        origin = issuer.GetLeftPart(UriPartial.Authority);
        this.handle = handle;
    }
    /// <inheritdoc/>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RequestUri is not { } url || !EndpointHttp.Safe(url, true) || url.GetLeftPart(UriPartial.Authority) != origin)
            throw new HttpRequestException("The request left the local origin.");
        return handle(request, cancellationToken);
    }
}

/// <summary>Test issuer options. The authorization code flow always uses PKCE.</summary>
/// <example><code>
/// static MemoryAuthorizationServerOptions&lt;IClient, IUser&gt; Setup(ManualClock clock) =&gt;
///     new() { Clock = clock };
/// </code></example>
public sealed record MemoryAuthorizationServerOptions<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    /// <summary>Issuer identifier and default endpoint base.</summary>
    public Uri Issuer { get; init; } = new("http://localhost");
    /// <summary>Clock shared by the server, policy and stores.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Seed registrations. A missing secret registers a public client.</summary>
    public IReadOnlyList<(TClient Client, Secret? Secret, string? UserId)> Clients { get; init; } = [];
    /// <summary>Seed users. The first is the default test identity.</summary>
    public IReadOnlyList<(TUser User, string Username, Secret Password)> Users { get; init; } = [];
    /// <summary>Enable authorization code issuance.</summary>
    public bool AuthorizationCode { get; init; } = true;
    /// <summary>Enable application credentials.</summary>
    public bool ClientCredentials { get; init; } = true;
    /// <summary>Enable refresh credentials and rotation.</summary>
    public bool RefreshToken { get; init; } = true;
    /// <summary>Enable device authorization.</summary>
    public bool DeviceCode { get; init; } = true;
    /// <summary>Opt into the legacy password grant.</summary>
    public bool Password { get; init; }
    /// <summary>Public endpoint overrides on this issuer's origin.</summary>
    public AuthorizationServerEndpoints Endpoints { get; init; } = new();
    /// <summary>Device confirmation page. Defaults to /device under the issuer.</summary>
    public Uri? VerificationUri { get; init; }
    /// <summary>Optional signing material for OpenID Connect.</summary>
    public SigningKeys? SigningKeys { get; init; }
    /// <summary>Optional supported scope vocabulary.</summary>
    public Scope? ScopesSupported { get; init; }
    /// <summary>Override token generation for tests.</summary>
    public ITokenGenerator<TClient, TUser>? Generator { get; init; }
    /// <summary>Override token policy for tests.</summary>
    public ITokenPolicy<TClient, TUser>? Policy { get; init; }
    /// <summary>Challenge realm.</summary>
    public string Realm { get; init; } = ProtocolDefaults.Realm;
    /// <summary>Override browser authentication for interactive test cases.</summary>
    public Func<HttpRequestMessage, AuthorizeAuthenticationRequest<TClient>, CancellationToken, Task<LoginResult<TUser>?>>? AuthenticateUserAsync { get; init; }
    /// <summary>Override automatic consent.</summary>
    public Func<AuthorizeAuthenticationRequest<TClient>, LoginResult<TUser>, Scope?, CancellationToken, Task<ConsentResult>>? HandleConsentAsync { get; init; }
    /// <summary>Optional additional profile claims.</summary>
    public Func<TUser, Scope?, AuthenticationContext?, CancellationToken, Task<JsonObject>>? UserClaimsAsync { get; init; }
    /// <summary>Restrict authenticated introspection clients to particular issued tokens.</summary>
    public Func<TClient, IssuedToken<TClient, TUser>, CancellationToken, Task<bool>>? CanIntrospectAsync { get; init; }
    /// <summary>Optional introspection claims.</summary>
    public Func<IssuedToken<TClient, TUser>, CancellationToken, Task<JsonObject>>? IntrospectionClaimsAsync { get; init; }
}

/// <summary>One isolated test issuer. Requests use real grant handlers and in-memory stores.</summary>
/// <example><code>
/// static HttpClient LocalClient() =&gt;
///     new MemoryAuthorizationServer&lt;IClient, IUser&gt;(new()).CreateHttpClient();
/// </code></example>
public sealed class MemoryAuthorizationServer<TClient, TUser> where TClient : class, IClient where TUser : class, IUser
{
    internal static readonly HttpRequestOptionsKey<TUser> Identity = new("Udibo.Testing.User");
    private readonly Dictionary<string, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>>> routes = new(StringComparer.Ordinal);
    private readonly Uri authorization;
    /// <summary>Resolved token policy used by every grant.</summary>
    public ITokenPolicy<TClient, TUser> Policy { get; }
    /// <summary>Resolved credential generator.</summary>
    public ITokenGenerator<TClient, TUser> Generator { get; }
    /// <summary>Trusted issuer identifier.</summary>
    public Uri Issuer { get; }
    /// <summary>Configured core server.</summary>
    public AuthorizationServer<TClient, TUser> Server { get; }
    /// <summary>In-memory accounts for seeding during the test.</summary>
    public MemoryUserService<TUser> Users { get; } = new();
    /// <summary>In-memory registrations.</summary>
    public MemoryClientService<TClient, TUser> Clients { get; }
    /// <summary>Outstanding code authorizations.</summary>
    public MemoryAuthorizationCodeService<TClient, TUser> Codes { get; }
    /// <summary>Device approvals and polling.</summary>
    public MemoryDeviceAuthorizationService<TClient, TUser> Devices { get; }
    /// <summary>Access and refresh state.</summary>
    public MemoryTokenStore<TClient, TUser> Tokens { get; }

    /// <summary>Build a new isolated issuer. Use only in tests. The default consent policy approves every requested scope.</summary>
    public MemoryAuthorizationServer(MemoryAuthorizationServerOptions<TClient, TUser>? options = null)
    {
        options ??= new();
        ArgumentNullException.ThrowIfNull(options.Issuer);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.Endpoints);
        Issuer = options.Issuer;
        var clock = options.Clock;
        Clients = new(Users);
        Codes = new(Clients, Users, clock);
        Devices = new(Clients, Users, clock);
        Tokens = new(Clients, Users, clock, Codes, Devices);
        foreach (var (user, name, password) in options.Users)
        {
            Users.Register(user, name, password);

        }
        foreach (var (client, secret, owner) in options.Clients) Clients.Register(client, secret, owner);
        var custom = options.Endpoints;
        Uri Endpoint(string path) => new(Issuer.OriginalString.TrimEnd('/') + "/oauth2/" + path);
        authorization = custom.Authorization ?? Endpoint("authorize");
        var urls = new AuthorizationServerEndpoints
        {
            Authorization = authorization,
            Token = custom.Token ?? Endpoint("token"),
            Revocation = custom.Revocation ?? Endpoint("revoke"),
            Introspection = custom.Introspection ?? Endpoint("introspect"),
            DeviceAuthorization = custom.DeviceAuthorization ?? (options.DeviceCode ? Endpoint("device_authorization") : null),
            Jwks = custom.Jwks,
            UserInfo = custom.UserInfo,
            EndSession = custom.EndSession
        };
        Policy = options.Policy ?? new DefaultTokenPolicy<TClient, TUser>(clock);
        Generator = options.Generator ?? new OpaqueTokenGenerator<TClient, TUser>();
        var services = new AuthorizationServices<TClient, TUser>
        {
            Clients = Clients,
            Users = Users,
            Codes = Codes,
            Devices = Devices,
            Tokens = Tokens,
            Issuer = Issuer,
            Endpoints = urls,
            SigningKeys = options.SigningKeys,
            VerificationUri = options.VerificationUri ?? new Uri(Issuer.OriginalString.TrimEnd('/') + "/device"),
            Policy = Policy,
            Generator = Generator,
            CanIntrospectAsync = options.CanIntrospectAsync,
            IntrospectionClaimsAsync = options.IntrospectionClaimsAsync,
            AuthenticateUserAsync = options.AuthenticateUserAsync ?? ((request, details, _) =>
            {
                var user = request.Options.TryGetValue(Identity, out var chosen) ? chosen : null;
                return Task.FromResult(user == null ? null : new LoginResult<TUser>(user)
                {
                    Reauthenticated = true,
                    AuthorizedScope = details.RequestedScope,
                    AuthenticationContext = new() { AuthTime = clock.GetUtcNow() }
                });
            }),
            HandleConsentAsync = options.HandleConsentAsync ?? ((_, _, scope, _) => Task.FromResult(new ConsentResult { Approved = true, Scope = scope }))
        };
        Server = new(new()
        {
            Services = services,
            Realm = options.Realm,
            Clock = clock,
            ScopesSupported = options.ScopesSupported,
            UserClaimsAsync = options.UserClaimsAsync,
            AuthorizationCode = options.AuthorizationCode ? new() { AllowRefreshToken = options.RefreshToken } : null,
            RefreshToken = options.RefreshToken ? new() : null,
            DeviceCode = options.DeviceCode ? new() { AllowRefreshToken = options.RefreshToken } : null,
            Password = options.Password ? new() { AllowRefreshToken = options.RefreshToken } : null,
            ClientCredentials = options.ClientCredentials ? new() : null
        });
        void Bind(ServerEndpoint route, Uri? configured, Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> action)
        {
            var address = services.Address(route, configured)!;
            if (address.GetLeftPart(UriPartial.Authority) != Issuer.GetLeftPart(UriPartial.Authority) || !routes.TryAdd(address.AbsolutePath, action))
                throw new ArgumentException("Server endpoints must have distinct paths on the issuer origin.", nameof(options));
        }
        Bind(ServerEndpoint.Metadata, null, Server.HandleMetadataRequestAsync);
        Bind(ServerEndpoint.OidcMetadata, null, Server.HandleOidcMetadataRequestAsync);
        Bind(ServerEndpoint.Authorization, urls.Authorization, Server.HandleAuthorizeRequestAsync);
        Bind(ServerEndpoint.Token, urls.Token, Server.HandleTokenRequestAsync);
        Bind(ServerEndpoint.Introspection, urls.Introspection, Server.HandleIntrospectionRequestAsync);
        Bind(ServerEndpoint.Revocation, urls.Revocation, Server.HandleRevocationRequestAsync);
        Bind(ServerEndpoint.DeviceAuthorization, urls.DeviceAuthorization, Server.HandleDeviceAuthorizationRequestAsync);
        Bind(ServerEndpoint.Jwks, urls.Jwks, Server.HandleJwksRequestAsync);
        Bind(ServerEndpoint.UserInfo, urls.UserInfo, Server.HandleUserInfoRequestAsync);
        Bind(ServerEndpoint.EndSession, urls.EndSession, Server.HandleEndSessionRequestAsync);
    }

    /// <summary>Create a caller-owned in-process client. Supply it as the DirectClient trusted transport.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "The returned HttpClient owns and disposes its handler.")]
    public HttpClient CreateHttpClient() => new(new LocalHttpMessageHandler(Issuer, HandleAsync)) { BaseAddress = Issuer, Timeout = Timeout.InfiniteTimeSpan };

    /// <summary>Route an absolute request to this issuer without opening a socket.</summary>
    public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        if (request.RequestUri is not { } url || !EndpointHttp.Safe(url, true) || url.GetLeftPart(UriPartial.Authority) != Issuer.GetLeftPart(UriPartial.Authority))
            throw new HttpRequestException("The request left the test issuer.");
        if (url.AbsolutePath == authorization.AbsolutePath && !request.Options.TryGetValue(Identity, out _))
            throw new InvalidOperationException("Use AuthorizeAsync for the browser step.");
        if (!routes.TryGetValue(url.AbsolutePath, out var action)) return new HttpResponseMessage(HttpStatusCode.NotFound);
        return await action(request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Complete the browser step as the supplied identity, or as the first seeded user.</summary>
    public async Task<HttpResponseMessage> AuthorizeAsync(Uri url, TUser? user = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(url);
        if (!url.IsAbsoluteUri || url.AbsolutePath != authorization.AbsolutePath) throw new ArgumentException("Expected the authorization endpoint.", nameof(url));
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        request.Options.Set(Identity, user ?? Users.First ?? throw new InvalidOperationException("Seed or supply a user before authorizing."));
        return await HandleAsync(request, cancellationToken).ConfigureAwait(false);
    }
}
