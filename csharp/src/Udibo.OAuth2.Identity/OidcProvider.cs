using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

/// <summary>Authorized-party validation for provider ID tokens.</summary>
/// <example><code>
/// static bool ChecksAuthorizedParty(AzpPolicy value) =&gt; value == AzpPolicy.Conditional;
/// </code></example>
public enum AzpPolicy
{
    /// <summary>Require the client identifier when azp is present or the audience contains multiple entries.</summary>
    Conditional,
    /// <summary>Check the audience but skip azp for an explicitly trusted provider with different semantics.</summary>
    Ignore
}
/// <summary>OpenID Connect client registration and verification settings.</summary>
/// <example><code>
/// static IExternalProvider Configure(OidcProviderOptions options) =&gt; new OidcProvider(options);
/// </code></example>
public sealed record OidcProviderOptions
{
    /// <summary>Stable application routing key.</summary>
    public string Id { get; init; } = "oidc";
    /// <summary>Provider label for sign-in UI.</summary>
    public string DisplayName { get; init; } = "OpenID Connect";
    /// <summary>Expected OpenID Provider identifier.</summary>
    public required string Issuer { get; init; }
    /// <summary>Client identifier that must appear in the audience.</summary>
    public required string ClientId { get; init; }
    /// <summary>Client credential. Omit for a public client.</summary>
    public Secret? ClientSecret { get; init; }
    /// <summary>Send the credential in an HTTP Basic header, the default, or the request form for a provider that refuses Basic. Needs a client secret.</summary>
    public ClientAuthenticationMethod? AuthenticationMethod { get; init; }
    /// <summary>Requested OpenID permissions.</summary>
    public Scope Scopes { get; init; } = Scope.Parse("openid email profile");
    /// <summary>How to check the authorized party.</summary>
    public AzpPolicy AuthorizedParty { get; init; }
    /// <summary>Clock for verification, caching and deadlines.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Permitted clock difference for ID token claims.</summary>
    public int ClockToleranceSeconds { get; init; } = ProtocolDefaults.IdTokenClockTolerance;
    /// <summary>Optional cache scoped to this trust policy.</summary>
    public IDiscoveryCache? DiscoveryCache { get; init; }
    /// <summary>Optional dedicated client. Disable automatic redirects and cookies.</summary>
    public HttpClient? HttpClient { get; init; }
}

/// <summary>Authorization code sign-in with discovery, PKCE and signed ID tokens.</summary>
/// <example><code>
/// static IExternalProvider Configure(OidcProviderOptions options) =&gt; new OidcProvider(options);
/// </code></example>
public sealed partial class OidcProvider : IExternalProvider
{
    private readonly OidcProviderOptions options;
    private readonly HttpClient http;
    private readonly EndpointHttp transport;
    private readonly IDiscoveryCache cache;
    private readonly ProviderKeys keys;
    private readonly Uri root;
    /// <summary>Validate the registration before any discovery traffic.</summary>
    public OidcProvider(OidcProviderOptions options) : this(options, null) { }

    internal OidcProvider(OidcProviderOptions options, string? directory)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Id);
        ArgumentException.ThrowIfNullOrEmpty(options.DisplayName);
        ArgumentException.ThrowIfNullOrEmpty(options.ClientId);
        ArgumentNullException.ThrowIfNull(options.Clock);
        ArgumentNullException.ThrowIfNull(options.Scopes);
        ArgumentOutOfRangeException.ThrowIfNegative(options.ClockToleranceSeconds);
        if (!Enum.IsDefined(options.AuthorizedParty)) throw new ArgumentOutOfRangeException(nameof(options));
        this.options = options;
        this.directory = directory;
        var uri = ExternalAuthFlow.Endpoint(Id, options.Issuer);
        if (uri.Query.Length > 0 || options.ClientSecret?.Expose().Length == 0) throw Configuration();
        if (options.AuthenticationMethod is { } method && (options.ClientSecret is null || !ProviderHttp.SendsSecret(method))) throw Configuration();
        root = new Uri(Trim(options.Issuer) + "/");
        http = options.HttpClient ?? ProviderHttp.PublicClient;
        transport = new(http, options.Clock, null);
        cache = options.DiscoveryCache ?? new MemoryDiscoveryCache(options.Clock);
        keys = new(Id, options.ClientId, transport, options.Clock, options.ClockToleranceSeconds, options.AuthorizedParty);
    }
    /// <inheritdoc/>
    public string Id => options.Id;
    /// <inheritdoc/>
    public string DisplayName => options.DisplayName;
    /// <inheritdoc/>
    public Scope DefaultScopes => options.Scopes;
    /// <inheritdoc/>
    public bool UsesPkce => true;
    /// <inheritdoc/>
    public bool UsesNonce => true;
    private ExternalAuthException Configuration() => new(Id, ExternalAuthErrorCode.Configuration);
    private static string Trim(string issuer) => issuer.EndsWith('/') ? issuer[..^1] : issuer;
    private sealed record Metadata(string Issuer, bool Required, AuthorizationServerEndpoints Endpoints);
    private string ReadIssuer(JsonElement document)
    {
        if (document.ValueKind != JsonValueKind.Object || !document.TryGetProperty("issuer", out var value) || value.ValueKind != JsonValueKind.String || value.GetString() is not { } issuer || (directory == null ? Trim(issuer) != Trim(options.Issuer) : issuer != MicrosoftDocumentIssuer)) throw EndpointHttp.Invalid("Unexpected discovery issuer.");
        return issuer;
    }
    private Metadata Parse(JsonElement document)
    {
        var issuer = ReadIssuer(document);
        var endpoints = AuthorizationServerEndpoints.Read(document, false);
        foreach (var url in new[] { endpoints.Authorization, endpoints.Token, endpoints.UserInfo, endpoints.Jwks })
            if (url != null) ExternalAuthFlow.Endpoint(Id, url.OriginalString);
        if (directory != null && (endpoints.Authorization?.Scheme != "https" || endpoints.Token?.Scheme != "https" || endpoints.Jwks?.Scheme != "https")) throw Configuration();
        return new(issuer, document.TryGetProperty("authorization_response_iss_parameter_supported", out var required) && required.ValueKind == JsonValueKind.True, endpoints);
    }
    private async Task<JsonElement> LoadAsync(CancellationToken ct)
    {
        async Task<JsonElement> GetAsync(string path)
        {
            var document = await transport.JsonAsync(EndpointHttp.JsonGet, new Uri(root, path), false, ProtocolDefaults.MaxKeySetBytes, ct).ConfigureAwait(false);
            _ = ReadIssuer(document);
            return document;
        }
        if (directory != null)
        {
            var microsoft = await GetAsync(".well-known/openid-configuration").ConfigureAwait(false);
            _ = Parse(microsoft);
            return microsoft;
        }
        JsonElement selected;
        try { selected = await GetAsync(".well-known/oauth-authorization-server").ConfigureAwait(false); }
        catch (UpstreamOAuth2Exception) { selected = await GetAsync(".well-known/openid-configuration").ConfigureAwait(false); }
        _ = Parse(selected);
        return selected;
    }
    private async Task<Metadata> DiscoverAsync(CancellationToken ct)
    {
        try { return Parse((await cache.ResolveAsync(directory == null ? options.Issuer : options.Issuer + "#microsoft", LoadAsync, ct).ConfigureAwait(false)).Metadata); }
#pragma warning disable CA1031 // A custom discovery cache is part of this provider boundary.
        catch (Exception) when (!ct.IsCancellationRequested) { throw Configuration(); }
#pragma warning restore CA1031
    }
    /// <inheritdoc/>
    public async Task<Secret> BuildAuthorizationUrlAsync(ExternalAuthTransient transient, Scope scopes, string? prompt = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        ExternalAuthFlow.Validate(this, transient);
        var meta = await DiscoverAsync(cancellationToken).ConfigureAwait(false);
        return await ProviderHttp.AuthorizeAsync(meta.Endpoints.Authorization ?? throw Configuration(), options.ClientId, transient, scopes.ToString(), prompt, [], cancellationToken).ConfigureAwait(false);
    }
    /// <inheritdoc/>
    public async Task<ExternalProfile> FetchProfileAsync(ExternalAuthTransient transient, Secret code, string? issuer = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transient);
        ArgumentNullException.ThrowIfNull(code);
        ExternalAuthFlow.Validate(this, transient);
        if (code.Expose().Length == 0) throw new ExternalAuthException(Id, ExternalAuthErrorCode.InvalidCallback);
        var ct = cancellationToken;
        var meta = await DiscoverAsync(ct).ConfigureAwait(false);
        if (directory != null) return await MicrosoftAsync(meta, transient, code, issuer, ct).ConfigureAwait(false);
        ProviderHttp.CheckIssuer(Id, meta.Issuer, issuer, meta.Required);
        var client = new TokenEndpointClient(transport, options.Clock, meta.Endpoints.Token ?? throw Configuration(), options.ClientId, options.ClientSecret, options.AuthenticationMethod ?? (options.ClientSecret is null ? ClientAuthenticationMethod.None : ClientAuthenticationMethod.ClientSecretBasic), null);
        PendingTokens tokens;
        try
        {
            tokens = await client.ExchangeAsync(new(StringComparer.Ordinal)
            {
                ["grant_type"] = "authorization_code",
                ["redirect_uri"] = transient.RedirectUri,
                ["code"] = code.Expose(),
                ["code_verifier"] = transient.CodeVerifier!.Expose()
            }, ct).ConfigureAwait(false);
        }
        catch (UpstreamOAuth2Exception) { throw ProviderHttp.Refused(Id); }
        var claims = await keys.VerifyAsync(tokens.Identity ?? throw ProviderHttp.Refused(Id), meta.Endpoints.Jwks ?? throw Configuration(), meta.Issuer, transient.Nonce!, ct).ConfigureAwait(false);
        if (claims.ContainsKey("at_hash"))
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(tokens.Access.Expose()));
            if (!new Secret(Base64Url.EncodeToString(hash.AsSpan(0, 16))).MatchesPresented(ProviderHttp.Text(claims["at_hash"]))) throw ProviderHttp.Refused(Id);
        }
        if (meta.Endpoints.UserInfo is { } url)
        {
            JsonObject? info;
            try { info = await ProviderHttp.GetAsync(http, options.Clock, Id, url, tokens.Access, ct).ConfigureAwait(false) as JsonObject; }
            catch (ExternalAuthException) { info = null; }
            if (info != null) Merge(claims, info);
        }
        return new()
        {
            Provider = Id,
            Subject = ProviderHttp.Text(claims["sub"])!,
            Email = ProviderHttp.Text(claims["email"]),
            EmailVerified = ProviderHttp.Flag(claims["email_verified"]),
            Name = ProviderHttp.Text(claims["name"]),
            GivenName = ProviderHttp.Text(claims["given_name"]),
            FamilyName = ProviderHttp.Text(claims["family_name"]),
            Picture = ProviderHttp.Text(claims["picture"]),
            Raw = claims
        };
    }
    private void Merge(JsonObject claims, JsonObject info)
    {
        if (ProviderHttp.Text(info["sub"]) != ProviderHttp.Text(claims["sub"])) throw ProviderHttp.Refused(Id);
        foreach (var (name, value) in info)
        {
            if (name is "iss" or "aud" or "azp" or "exp" or "iat" or "nbf" or "nonce" or "sub" or "at_hash" or "auth_time" or "acr" or "amr" or "sid" or "events" or "c_hash" or "s_hash" or "jti" or "cnf" or "sub_jwk" or "__proto__" or "constructor" or "prototype" or "email" or "email_verified") continue;
            claims[name] = value?.DeepClone();
        }
        if (ProviderHttp.Text(info["email"]) is { Length: > 0 } address)
        {
            if (info.TryGetPropertyValue("email_verified", out var flag)) claims["email_verified"] = flag?.DeepClone();
            else if (address != ProviderHttp.Text(claims["email"])) claims.Remove("email_verified");
            claims["email"] = address;
        }
    }
}

internal sealed class ProviderKeys(string id, string clientId, EndpointHttp transport, TimeProvider clock, int tolerance, AzpPolicy party, bool apple = false)
{
    private static readonly HashSet<string> Algorithms = new(StringComparer.Ordinal) { "ES256", "RS256" };
    private static readonly HashSet<string> AppleAlgorithms = new(StringComparer.Ordinal) { "RS256" };
    private readonly Lock gate = new();
    private Uri? endpoint;
    private IssuerKeyCache? cache;
    internal async Task<JsonObject> VerifyAsync(Secret token, Uri uri, string issuer, Secret nonce, CancellationToken ct, bool microsoft = false)
    {
        try
        {
            var allowed = apple ? AppleAlgorithms : Algorithms;
            var header = IdTokenValidation.Header(token, allowed);
            if ((apple || microsoft) && (!header.TryGetProperty("kid", out var kid) || string.IsNullOrEmpty(kid.GetString()))) throw ProviderHttp.Refused(id);
            IssuerKeyCache current;
            lock (gate)
            {
                if (cache == null || endpoint != uri) { cache = new(transport, uri, clock, IdentityDefaults.ExternalJwksTtlMs, IdentityDefaults.ExternalJwksRefetchIntervalMs); endpoint = uri; }
                current = cache;
            }
            var keys = await current.GetAsync(header, ct).ConfigureAwait(false);
            var validator = new IdTokenValidation(issuer, clientId, clock) { ToleranceSeconds = tolerance, IgnoreAuthorizedParty = party == AzpPolicy.Ignore };
            var (claims, signer) = validator.VerifySignature(token, keys, allowed);
            if (microsoft) validator = validator with { Issuer = OidcProvider.MicrosoftIssuer(claims) };
            validator.CheckClaims(claims, null, null, false);
            if (!claims.TryGetProperty("nonce", out var expected) || expected.ValueKind != JsonValueKind.String || !nonce.MatchesPresented(expected.GetString())) throw new ExternalAuthException(id, ExternalAuthErrorCode.NonceMismatch);
            if (microsoft && (!signer.TryGetProperty("issuer", out var field) || field.ValueKind != JsonValueKind.String ||
                field.GetString() != validator.Issuer && field.GetString() != OidcProvider.MicrosoftTemplate)) throw ProviderHttp.Refused(id);
            return JsonObject.Create(claims)!;
        }
        catch (UpstreamOAuth2Exception) { throw ProviderHttp.Refused(id); }
    }
}

/// <example><code>
/// static IExternalProvider ForApple(AppleProviderOptions options) =&gt; ExternalProviders.Apple(options);
/// </code></example>
public static partial class ExternalProviders
{
    /// <summary>Create a Google OpenID Connect connector for the registered client.</summary>
    public static OidcProvider Google(SocialProviderOptions options, AzpPolicy authorizedParty = AzpPolicy.Conditional, IDiscoveryCache? discoveryCache = null, int? clockToleranceSeconds = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ClientSecret);
        return new(new()
        {
            Id = "google",
            DisplayName = "Google",
            Issuer = "https://accounts.google.com",
            ClientId = options.ClientId,
            ClientSecret = options.ClientSecret,
            Scopes = options.Scopes ?? Scope.Parse("openid email profile"),
            HttpClient = options.HttpClient,
            Clock = options.Clock,
            DiscoveryCache = discoveryCache,
            AuthorizedParty = authorizedParty,
            ClockToleranceSeconds = clockToleranceSeconds ?? ProtocolDefaults.IdTokenClockTolerance
        });
    }
}
