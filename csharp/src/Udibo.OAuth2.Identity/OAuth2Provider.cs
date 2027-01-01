using System.Collections.Immutable;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

/// <summary>Provider-specific profile mapping before adding the trusted provider identifier.</summary>
/// <example><code>
/// static bool HasVerifiedEmail(OAuth2ProfileMapping value) =&gt; value.EmailVerified == true &amp;&amp; !string.IsNullOrEmpty(value.Email);
/// </code></example>
public sealed record OAuth2ProfileMapping
{
    /// <summary>Stable account identifier at the provider.</summary>
    public required string Subject { get; init; }
    /// <summary>Provider-supplied address.</summary>
    public string? Email { get; init; }
    /// <summary>Whether the same source verified this address.</summary>
    public bool EmailVerified { get; init; }
    /// <summary>Display name.</summary>
    public string? Name { get; init; }
    /// <summary>Given name.</summary>
    public string? GivenName { get; init; }
    /// <summary>Family name.</summary>
    public string? FamilyName { get; init; }
    /// <summary>Profile image location.</summary>
    public string? Picture { get; init; }
    /// <inheritdoc/>
    public override string ToString() => nameof(OAuth2ProfileMapping);
}
/// <summary>Token response for provider-specific mapping only.</summary>
/// <example><code>
/// static OAuth2ProfileMapping Map(System.Text.Json.Nodes.JsonObject profile, OAuth2TokenResult tokens,
///     OAuth2ProfileMapper mapper) =&gt; mapper(profile, tokens);
/// </code></example>
public sealed class OAuth2TokenResult
{
    private readonly JsonObject raw;
    internal OAuth2TokenResult(Secret accessToken, JsonObject raw) => (AccessToken, this.raw) = (accessToken, raw);
    /// <summary>Bearer credential for profile requests.</summary>
    public Secret AccessToken { get; }
    /// <summary>Access sensitive token fields explicitly. Never log this object.</summary>
    public JsonObject Expose() => raw;
}
/// <summary>Map provider fields to an account. Profile contains the sensitive token response when no profile endpoint is set.</summary>
/// <example><code>
/// static OAuth2ProfileMapping Map(System.Text.Json.Nodes.JsonObject profile, OAuth2TokenResult tokens,
///     OAuth2ProfileMapper mapper) =&gt; mapper(profile, tokens);
/// </code></example>
public delegate OAuth2ProfileMapping OAuth2ProfileMapper(JsonObject profile, OAuth2TokenResult tokens);
/// <summary>Fixed endpoints and provider-specific mapping for OAuth sign-in without an ID token.</summary>
/// <example><code>
/// static IExternalProvider Configure(OAuth2ProviderOptions options) =&gt; new OAuth2Provider(options);
/// </code></example>
public sealed record OAuth2ProviderOptions
{
    /// <summary>Clock for outbound request deadlines.</summary>
    public TimeProvider Clock { get; init; } = TimeProvider.System;
    /// <summary>Stable provider key.</summary>
    public required string Id { get; init; }
    /// <summary>Provider name for UI.</summary>
    public required string DisplayName { get; init; }
    /// <summary>Browser authorization endpoint.</summary>
    public required string AuthorizationEndpoint { get; init; }
    /// <summary>Code redemption endpoint.</summary>
    public required string TokenEndpoint { get; init; }
    /// <summary>Profile endpoint. When omitted, the mapper receives the token document.</summary>
    public string? UserInfoEndpoint { get; init; }
    /// <summary>Registered client identifier.</summary>
    public required string ClientId { get; init; }
    /// <summary>Client credential sent as <see cref="AuthenticationMethod"/> says.</summary>
    public required Secret ClientSecret { get; init; }
    /// <summary>Send the credential in the request form or, for a provider that reads it only from there, an HTTP Basic header. Other methods are refused.</summary>
    public ClientAuthenticationMethod AuthenticationMethod { get; init; } = ClientAuthenticationMethod.ClientSecretPost;
    /// <summary>Map the profile and sensitive token document. Never log either argument or copy tokens to the profile.</summary>
    public required OAuth2ProfileMapper MapProfile { get; init; }
    /// <summary>Default profile permissions.</summary>
    public required Scope DefaultScopes { get; init; }
    /// <summary>Provider's scope delimiter.</summary>
    public string ScopeSeparator { get; init; } = " ";
    /// <summary>Use the S256 challenge.</summary>
    public bool UsesPkce { get; init; }
    /// <summary>Fixed additional authorization fields.</summary>
    public ImmutableDictionary<string, string> AuthorizationParameters { get; init; } = ImmutableDictionary<string, string>.Empty;
    /// <summary>Issuer to compare against the callback.</summary>
    public string? Issuer { get; init; }
    /// <summary>Require an issuer in every callback.</summary>
    public bool RequireIssuer { get; init; }
}

internal static class ProviderHttp
{
    internal static HttpClient PublicClient { get; } = new(PublicNetwork.CreateHandler()) { Timeout = Timeout.InfiniteTimeSpan };
    private const int Limit = IdentityDefaults.ExternalProviderResponseBytes;
    internal static string? Text(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var text) ? text : null;
    internal static bool Flag(JsonNode? node) => node is JsonValue v && v.TryGetValue<bool>(out var flag) && flag;
    internal static ExternalAuthException Refused(string id) => new(id, ExternalAuthErrorCode.ProviderError);
    internal static void CheckIssuer(string id, string? expected, string? actual, bool required)
    {
        if (actual is null ? required : actual != expected) throw new ExternalAuthException(id, ExternalAuthErrorCode.InvalidCallback);
    }
    internal static async Task<JsonNode> ReadAsync(HttpClient http, TimeProvider clock, string id, HttpRequestMessage request, CancellationToken ct, bool optional = false)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(IdentityDefaults.ExternalProviderTimeoutMs), clock);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct, deadline.Token);
        var target = request.RequestUri;
        try
        {
            if (request.RequestUri?.Host == "api.github.com")
            {
                request.Headers.UserAgent.ParseAdd("Udibo.OAuth2");
                request.Headers.Accept.Add(new("application/vnd.github+json"));
            }
            else request.Headers.Accept.Add(new("application/json"));
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            if (response.RequestMessage?.RequestUri is { } final && final != target) throw Refused(id);
            if (optional && !response.IsSuccessStatusCode && (int)response.StatusCode >= 400) return new JsonObject();
            if (!response.IsSuccessStatusCode || response.Content.Headers.ContentLength > Limit) throw Refused(id);
            await response.Content.LoadIntoBufferAsync(Limit, timeout.Token).ConfigureAwait(false);
            var bytes = await response.Content.ReadAsByteArrayAsync(timeout.Token).ConfigureAwait(false);
            if (bytes.Length > Limit) throw Refused(id);
            JwsKey.ValidateJson(bytes);
            return JsonNode.Parse(bytes, documentOptions: new() { AllowDuplicateProperties = false }) ?? (optional ? new JsonObject() : throw Refused(id));
        }
        catch (ExternalAuthException) { throw; }
#pragma warning disable CA1031 // Keep transport messages and provider content out of public diagnostics.
        catch (Exception) when (!ct.IsCancellationRequested) { throw Refused(id); }
#pragma warning restore CA1031
    }
    internal static async Task<JsonObject> TokenAsync(HttpClient http, TimeProvider clock, string id, Uri endpoint, Dictionary<string, string> form, CancellationToken ct, Secret? basic = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, endpoint) { Content = new FormUrlEncodedContent(form) };
        if (basic is not null) request.Headers.Authorization = AuthenticationHeaderValue.Parse(basic.Expose());
        var result = await ReadAsync(http, clock, id, request, ct).ConfigureAwait(false);
        if (result is not JsonObject json || !string.IsNullOrEmpty(Text(json["error"]))) throw Refused(id);
        return json;
    }
    internal static bool SendsSecret(ClientAuthenticationMethod method) => method == ClientAuthenticationMethod.ClientSecretBasic || method == ClientAuthenticationMethod.ClientSecretPost;
    internal static Secret Credential(string id, JsonNode? node)
    {
        if (Text(node) is not { Length: > 0 } text || text == Secret.Placeholder || text.Any(char.IsControl)) throw Refused(id);
        return new(text);
    }
    internal static async Task<JsonNode> GetAsync(HttpClient http, TimeProvider clock, string id, Uri uri, Secret? bearer, CancellationToken ct, bool optional = false)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        if (bearer is not null) request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer.Expose());
        return await ReadAsync(http, clock, id, request, ct, optional).ConfigureAwait(false);
    }
    internal static IReadOnlyList<KeyValuePair<string, string>> Query(Uri uri) => uri.Query.Length == 0 ? [] : ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(uri.Query[1..]));
    internal static async Task<Secret> AuthorizeAsync(Uri endpoint, string clientId, ExternalAuthTransient transient, string scope, string? prompt, IEnumerable<KeyValuePair<string, string>> extra, CancellationToken ct, bool includeResponseType = true)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in Query(endpoint).Concat(extra)) fields[pair.Key] = pair.Value;
        if (includeResponseType) fields["response_type"] = "code";
        fields["client_id"] = clientId;
        fields["redirect_uri"] = transient.RedirectUri;
        fields["scope"] = scope;
        fields["state"] = transient.State.Expose();
        if (transient.CodeVerifier is { } verifier)
        {
            fields["code_challenge"] = Pkce.Challenge(verifier);
            fields["code_challenge_method"] = "S256";
        }
        if (transient.Nonce is { } nonce) fields["nonce"] = nonce.Expose();
        if (!string.IsNullOrEmpty(prompt)) fields["prompt"] = prompt;
        using var encoded = new FormUrlEncodedContent(fields);
        return new(endpoint.GetLeftPart(UriPartial.Path) + "?" + await encoded.ReadAsStringAsync(ct).ConfigureAwait(false));
    }
}

/// <summary>OAuth code flow with fixed provider endpoints. Use an OIDC connector for signed identity tokens.</summary>
/// <example><code>
/// static IExternalProvider Configure(OAuth2ProviderOptions options) =&gt; new OAuth2Provider(options);
/// </code></example>
public sealed class OAuth2Provider : IExternalProvider
{
    private readonly OAuth2ProviderOptions options;
    private readonly Uri authorize, token;
    private readonly Uri? profile;
    private readonly HttpClient http;
    /// <summary>Use the public-network handler with automatic redirects disabled.</summary>
    public OAuth2Provider(OAuth2ProviderOptions options) : this(ProviderHttp.PublicClient, options) { }
    /// <summary>Supply a dedicated client with PublicNetwork.CreateHandler and redirects disabled.</summary>
    public OAuth2Provider(HttpClient httpClient, OAuth2ProviderOptions options)
    {
        ArgumentNullException.ThrowIfNull(httpClient);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Id);
        ArgumentException.ThrowIfNullOrEmpty(options.DisplayName);
        ArgumentNullException.ThrowIfNull(options.Clock);
        http = httpClient;
        this.options = options;
        authorize = ExternalAuthFlow.Endpoint(Id, options.AuthorizationEndpoint);
        token = ExternalAuthFlow.Endpoint(Id, options.TokenEndpoint);
        if (options.UserInfoEndpoint is { } url) profile = ExternalAuthFlow.Endpoint(Id, url);
        if (options.Issuer is { } issuer) ExternalAuthFlow.Endpoint(Id, issuer);
        if (options.RequireIssuer && options.Issuer is null || string.IsNullOrEmpty(options.ClientId) || string.IsNullOrEmpty(options.ClientSecret?.Expose()) || !ProviderHttp.SendsSecret(options.AuthenticationMethod) || options.MapProfile is null || options.DefaultScopes is null ||
            ProviderHttp.Query(authorize).Concat(options.AuthorizationParameters).Any(pair => pair.Key is "client_secret" or "code_verifier" or "access_token" or "code_challenge" or "code_challenge_method" or "nonce"))
            throw new ExternalAuthException(Id, ExternalAuthErrorCode.Configuration);
    }
    /// <inheritdoc/>
    public string Id => options.Id;
    /// <inheritdoc/>
    public string DisplayName => options.DisplayName;
    /// <inheritdoc/>
    public Scope DefaultScopes => options.DefaultScopes;
    /// <inheritdoc/>
    public bool UsesPkce => options.UsesPkce;
    /// <inheritdoc/>
    public bool UsesNonce => false;
    /// <inheritdoc/>
    public Task<Secret> BuildAuthorizationUrlAsync(ExternalAuthTransient transient, Scope scopes, string? prompt = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scopes);
        ArgumentNullException.ThrowIfNull(transient);
        ExternalAuthFlow.Validate(this, transient);
        return ProviderHttp.AuthorizeAsync(authorize, options.ClientId, transient, string.Join(options.ScopeSeparator, scopes.Tokens), prompt, options.AuthorizationParameters, cancellationToken);
    }
    /// <inheritdoc/>
    public async Task<ExternalProfile> FetchProfileAsync(ExternalAuthTransient transient, Secret code, string? issuer = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(transient);
        ArgumentNullException.ThrowIfNull(code);
        ExternalAuthFlow.Validate(this, transient);
        if (code.Expose().Length == 0) throw new ExternalAuthException(Id, ExternalAuthErrorCode.InvalidCallback);
        ProviderHttp.CheckIssuer(Id, options.Issuer, issuer, options.RequireIssuer);
        var form = new Dictionary<string, string>(StringComparer.Ordinal) { ["grant_type"] = "authorization_code", ["redirect_uri"] = transient.RedirectUri, ["code"] = code.Expose() };
        var basic = options.AuthenticationMethod == ClientAuthenticationMethod.ClientSecretBasic ? new BasicAuth(options.ClientId, options.ClientSecret).Encode() : null;
        if (basic is null)
        {
            form["client_id"] = options.ClientId;
            form["client_secret"] = options.ClientSecret.Expose();
        }
        if (transient.CodeVerifier is { } verifier) form["code_verifier"] = verifier.Expose();
        var tokens = await ProviderHttp.TokenAsync(http, options.Clock, Id, token, form, cancellationToken, basic).ConfigureAwait(false);
        var access = ProviderHttp.Credential(Id, tokens["access_token"]);
        var raw = profile is null ? tokens : await ProviderHttp.GetAsync(http, options.Clock, Id, profile, access, cancellationToken).ConfigureAwait(false) as JsonObject ?? throw ProviderHttp.Refused(Id);
        var mapped = options.MapProfile(raw, new(access, tokens));
        if (string.IsNullOrEmpty(mapped?.Subject)) throw ProviderHttp.Refused(Id);
        return new() { Provider = Id, Subject = mapped.Subject, Name = mapped.Name, GivenName = mapped.GivenName, FamilyName = mapped.FamilyName, Picture = mapped.Picture, Email = mapped.Email, EmailVerified = mapped.EmailVerified, Raw = profile is null ? new() : raw };
    }
}
