using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Identity;

public static partial class ExternalProviders
{
    /// <summary>Sign in with Microsoft using common, organizations or a directory GUID. Identify users by subject, never by email.</summary>
    public static OidcProvider Microsoft(SocialProviderOptions options, string audience, IDiscoveryCache? discoveryCache = null, int? clockToleranceSeconds = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(options.ClientSecret);
        if (audience is not ("common" or "organizations") && !OidcProvider.IsDirectoryId(audience))
            throw new ExternalAuthException("microsoft", ExternalAuthErrorCode.Configuration);
        var directory = audience.ToLowerInvariant();
        return new(new()
        {
            Id = "microsoft",
            DisplayName = "Microsoft",
            Issuer = OidcProvider.Authority(directory),
            ClientId = options.ClientId,
            ClientSecret = options.ClientSecret,
            Scopes = options.Scopes ?? Scope.Parse("openid email profile"),
            HttpClient = options.HttpClient,
            Clock = options.Clock,
            DiscoveryCache = discoveryCache,
            ClockToleranceSeconds = clockToleranceSeconds ?? ProtocolDefaults.IdTokenClockTolerance
        }, directory);
    }
}

public sealed partial class OidcProvider
{
    private readonly string? directory;
    private const string Prefix = "https://login.microsoftonline.com/";
    internal const string MicrosoftTemplate = Prefix + "{tenantid}/v2.0";
    private string MicrosoftDocumentIssuer => directory is "common" or "organizations" ? MicrosoftTemplate : options.Issuer;
    internal static string Authority(string tenant) => Prefix + tenant + "/v2.0";
    internal static bool IsDirectoryId(string? value) => value is { Length: 36 } && Guid.TryParseExact(value, "D", out var parsed) &&
        string.Equals(value, parsed.ToString("D"), StringComparison.OrdinalIgnoreCase);

    internal static string MicrosoftIssuer(JsonElement claims)
    {
        if (!claims.TryGetProperty("tid", out var tid) || tid.ValueKind != JsonValueKind.String || !IsDirectoryId(tid.GetString()))
            throw ProviderHttp.Refused("microsoft");
        return Authority(tid.GetString()!);
    }

    private bool Allows(string tenant) => directory switch
    {
        "common" => true,
        "organizations" => !string.Equals(tenant, "9188040d-6c67-4c5b-b112-36a304b66dad", StringComparison.OrdinalIgnoreCase),
        _ => string.Equals(directory, tenant, StringComparison.OrdinalIgnoreCase)
    };

    private async Task<ExternalProfile> MicrosoftAsync(Metadata meta, ExternalAuthTransient transient, Secret code, string? issuer, CancellationToken ct)
    {
        if (issuer != null)
        {
            var tenant = issuer.Length == Prefix.Length + 36 + "/v2.0".Length ? issuer.Substring(Prefix.Length, 36) : "";
            if (!IsDirectoryId(tenant) || !Allows(tenant) || issuer != Authority(tenant))
                throw new ExternalAuthException(Id, ExternalAuthErrorCode.InvalidCallback);
        }
        else if (meta.Required) throw new ExternalAuthException(Id, ExternalAuthErrorCode.InvalidCallback);

        var result = await ProviderHttp.TokenAsync(http, options.Clock, Id, meta.Endpoints.Token!, new(StringComparer.Ordinal)
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = options.ClientId,
            ["client_secret"] = options.ClientSecret!.Expose(),
            ["redirect_uri"] = transient.RedirectUri,
            ["code"] = code.Expose(),
            ["code_verifier"] = transient.CodeVerifier!.Expose()
        }, ct).ConfigureAwait(false);
        var claims = await keys.VerifyAsync(ProviderHttp.Credential(Id, result["id_token"]), meta.Endpoints.Jwks!, meta.Issuer, transient.Nonce!, ct, microsoft: true).ConfigureAwait(false);
        var tid = ProviderHttp.Text(claims["tid"])!;
        if (!Allows(tid)) throw ProviderHttp.Refused(Id);
        ProviderHttp.CheckIssuer(Id, Authority(tid), issuer, meta.Required);
        if (claims.ContainsKey("at_hash"))
        {
            var access = ProviderHttp.Credential(Id, result["access_token"]);
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes(access.Expose()));
            if (!new Secret(Base64Url.EncodeToString(hash.AsSpan(0, 16))).MatchesPresented(ProviderHttp.Text(claims["at_hash"]))) throw ProviderHttp.Refused(Id);
        }
        var oid = ProviderHttp.Text(claims["oid"]);
        if (!IsDirectoryId(oid)) throw ProviderHttp.Refused(Id);
        string? Field(string name) => ProviderHttp.Text(claims[name]) is { Length: > 0 } value ? value : null;
        return new()
        {
            Provider = Id,
            Subject = $"{tid}:{oid}".ToLowerInvariant(),
            Email = Field("email"),
            EmailVerified = false,
            Name = Field("name"),
            GivenName = Field("given_name"),
            FamilyName = Field("family_name"),
            Raw = claims
        };
    }
}
