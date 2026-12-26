using System.Collections.Immutable;
using System.Net;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Default route, accepted methods and discovery field shared by the core and framework adapters.</summary>
/// <example><code>
/// static string Route(ServerEndpoint endpoint) =&gt; endpoint.Path;
/// </code></example>
public sealed class ServerEndpoint
{
    private ServerEndpoint(string name, string path, string? metadataField, params string[] methods)
    {
        Name = name; Path = path; MetadataField = metadataField; Methods = [.. methods];
    }
    /// <summary>Endpoint identifier in the shared specification.</summary>
    public string Name { get; }
    /// <summary>Route appended to the issuer.</summary>
    public string Path { get; }
    /// <summary>Field advertised in discovery when enabled.</summary>
    public string? MetadataField { get; }
    /// <summary>Supported HTTP verbs.</summary>
    public ImmutableArray<string> Methods { get; }
    /// <summary>Authorization request endpoint.</summary>
    public static ServerEndpoint Authorization { get; } = new("authorization", "/authorize", "authorization_endpoint", "GET", "POST");
    /// <summary>Credential exchange endpoint.</summary>
    public static ServerEndpoint Token { get; } = new("token", "/token", "token_endpoint", "POST");
    /// <summary>Token revocation.</summary>
    public static ServerEndpoint Revocation { get; } = new("revocation", "/revoke", "revocation_endpoint", "POST");
    /// <summary>Token inspection.</summary>
    public static ServerEndpoint Introspection { get; } = new("introspection", "/introspect", "introspection_endpoint", "POST");
    /// <summary>Device flow initiation.</summary>
    public static ServerEndpoint DeviceAuthorization { get; } = new("deviceAuthorization", "/device_authorization", "device_authorization_endpoint", "POST");
    /// <summary>Public signing keys.</summary>
    public static ServerEndpoint Jwks { get; } = new("jwks", "/jwks", "jwks_uri", "GET");
    /// <summary>OpenID profile claims.</summary>
    public static ServerEndpoint UserInfo { get; } = new("userinfo", "/userinfo", "userinfo_endpoint", "GET", "POST");
    /// <summary>RP-initiated logout.</summary>
    public static ServerEndpoint EndSession { get; } = new("endSession", "/end_session", "end_session_endpoint", "GET", "POST");
    /// <summary>RFC 8414 metadata.</summary>
    public static ServerEndpoint Metadata { get; } = new("metadata", "/.well-known/oauth-authorization-server", null, "GET");
    /// <summary>OpenID discovery.</summary>
    public static ServerEndpoint OidcMetadata { get; } = new("oidcMetadata", "/.well-known/openid-configuration", null, "GET");
    /// <summary>Every defined route, including optional endpoints.</summary>
    public static ImmutableArray<ServerEndpoint> All { get; } = [Authorization, Token, Revocation, Introspection, DeviceAuthorization, Jwks, UserInfo, EndSession, Metadata, OidcMetadata];

    internal HttpResponseMessage Refusal()
    {
        var response = new HttpResponseMessage(HttpStatusCode.MethodNotAllowed);
        foreach (var verb in Methods) response.Content.Headers.Allow.Add(verb);
        return response;
    }
}

public sealed partial class AuthorizationServer<TClient, TUser>
{
    /// <summary>Builds an independent metadata document for the supplied issuer and its installed grants.</summary>
    public JsonObject Metadata(AuthorizationServices<TClient, TUser> services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.Validate(options);
        return BuildMetadata(services);
    }

    private JsonObject BuildMetadata(AuthorizationServices<TClient, TUser> services)
    {
        var issuer = services.Issuer ?? throw new OAuth2Exception(ErrorCode.ServerError);
        var urls = services.Endpoints;
        var doc = new JsonObject { ["issuer"] = issuer.OriginalString };
        void Add(ServerEndpoint endpoint, Uri? address) => doc[endpoint.MetadataField!] = services.Address(endpoint, address)!.OriginalString;
        Add(ServerEndpoint.Authorization, urls.Authorization);
        Add(ServerEndpoint.Token, urls.Token ?? services.TokenEndpoint);
        Add(ServerEndpoint.Revocation, urls.Revocation);
        Add(ServerEndpoint.Introspection, urls.Introspection);
        if (options.DeviceCode != null || urls.DeviceAuthorization != null) Add(ServerEndpoint.DeviceAuthorization, urls.DeviceAuthorization);
        static JsonArray Values(IEnumerable<string> values) => new(values.Select(v => (JsonNode?)v).ToArray());
        var grants = new List<string>();
        bool code = options.AuthorizationCode != null;
        if (code) grants.Add(GrantType.AuthorizationCode.ToString());
        if (options.DeviceCode != null) grants.Add(GrantType.DeviceCode.ToString());
        if (options.RefreshToken != null) grants.Add(GrantType.RefreshToken.ToString());
        if (options.ClientCredentials != null) grants.Add(GrantType.ClientCredentials.ToString());
        if (options.Password != null) grants.Add(GrantType.Password.ToString());
        if (options.TokenExchange != null) grants.Add(GrantType.TokenExchange.ToString());
        foreach (var extra in options.ExtraGrants) grants.Add(extra.Type.ToString());
        doc["grant_types_supported"] = Values(grants);
        doc["token_endpoint_auth_methods_supported"] = Values(["client_secret_basic", "client_secret_post", "none"]);
        doc["response_types_supported"] = Values(code ? ["code"] : []);
        if (code)
        {
            if (options.AuthorizationCode!.ChallengeMethods.Count > 0) doc["code_challenge_methods_supported"] = Values(options.AuthorizationCode.ChallengeMethods.Keys);
            doc["authorization_response_iss_parameter_supported"] = true;
            doc["prompt_values_supported"] = Values(options.PromptValuesSupported.Distinct(StringComparer.Ordinal));
            doc["request_parameter_supported"] = false;
            doc["request_uri_parameter_supported"] = false;
        }
        if ((services.ScopesSupported ?? options.ScopesSupported) is { } scopes) doc["scopes_supported"] = Values(scopes.Tokens);
        if ((services.ClaimsSupported ?? options.ClaimsSupported) is { } claims) doc["claims_supported"] = Values(claims);
        if (options.ProofVerifier != null) doc["dpop_signing_alg_values_supported"] = Values([DpopKey.Algorithm]);
        if (services.SigningKeys is { } keys)
        {
            Add(ServerEndpoint.Jwks, urls.Jwks);
            Add(ServerEndpoint.UserInfo, urls.UserInfo ?? services.UserInfoEndpoint);
            if (options.EndSessionAsync != null) Add(ServerEndpoint.EndSession, urls.EndSession);
            doc["id_token_signing_alg_values_supported"] = Values(keys.Algorithms);
            doc["subject_types_supported"] = Values(["public"]);
            if (code && !options.AcrValuesSupported.IsDefaultOrEmpty) doc["acr_values_supported"] = Values(options.AcrValuesSupported.Distinct(StringComparer.Ordinal));
        }
        foreach (var field in doc.ToArray())
        {
            if (field.Key != "response_types_supported" && field.Value is JsonArray { Count: 0 }) doc.Remove(field.Key);
        }
        return doc;
    }

    /// <summary>Serves RFC 8414 metadata from the resolved services.</summary>
    public Task<HttpResponseMessage> HandleMetadataRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default) => DiscoveryAsync(request, false, cancellationToken);
    /// <summary>Serves OpenID discovery when signing keys are configured.</summary>
    public Task<HttpResponseMessage> HandleOidcMetadataRequestAsync(HttpRequestMessage request, CancellationToken cancellationToken = default) => DiscoveryAsync(request, true, cancellationToken);

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "The HTTP boundary maps errors and propagates cancellation.")]
    private async Task<HttpResponseMessage> DiscoveryAsync(HttpRequestMessage request, bool oidc, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var endpoint = (oidc ? ServerEndpoint.OidcMetadata : ServerEndpoint.Metadata);
        if (!endpoint.Methods.Contains(request.Method.Method)) return endpoint.Refusal();
        try
        {
            var services = await ResolveServicesAsync(request, cancellationToken).ConfigureAwait(false);
            if (oidc && services.SigningKeys == null) throw new OAuth2Exception(ErrorCode.NotFound, new() { Message = "OIDC issuance is not enabled" });
            return Document(BuildMetadata(services), options.DiscoveryCacheControl);
        }
        catch (Exception error)
        {
            var mapped = OAuth2Exception.FromException(error, cancellationToken);
            if (mapped.Status >= 500) options.Report(LogFailure, error);
            return mapped.ToOAuth2Response();
        }
    }
}
