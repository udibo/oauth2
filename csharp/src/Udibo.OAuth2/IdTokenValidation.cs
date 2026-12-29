using System.Security.Cryptography;
using System.Text.Json;

namespace Udibo.OAuth2;

internal sealed record IdTokenValidation(string Issuer, string ClientId, TimeProvider Clock)
{
    internal const string IssuerMismatch = "ID token issuer does not match the configured issuer";
    internal const string NotYetValid = "ID token is not valid yet. Check the client and provider clocks.";

    internal string? AlternateIssuer { get; init; }
    internal bool IgnoreAuthorizedParty { get; init; }
    internal int ToleranceSeconds { get; init; } = ProtocolDefaults.IdTokenClockTolerance;

    internal static void AddAlgorithms(HashSet<string> algorithms, IReadOnlyCollection<SigningAlgorithm> values)
    {
        if (values is not { Count: > 0 }) throw new ArgumentException("Missing verification algorithms.", nameof(values));
        foreach (var algorithm in values)
        {
            string name = algorithm switch
            {
                SigningAlgorithm.RS256 => "RS256",
                SigningAlgorithm.ES256 => "ES256",
                SigningAlgorithm.MLDsa44 => "ML-DSA-44",
                SigningAlgorithm.MLDsa65 => "ML-DSA-65",
                SigningAlgorithm.MLDsa87 => "ML-DSA-87",
                _ => throw new ArgumentOutOfRangeException(nameof(values))
            };
            if (name.StartsWith("ML-", StringComparison.Ordinal) && !System.Security.Cryptography.MLDsa.IsSupported)
                throw new PlatformNotSupportedException("ML-DSA is unavailable on this platform.");
            algorithms.Add(name);
        }
    }

    private static UpstreamOAuth2Exception Refused() => EndpointHttp.Invalid("The ID token did not verify.");

    internal static JsonElement Header(Secret token, IReadOnlySet<string> allowed, AccessTokenTypes? accessTypes = null, bool logout = false)
    {
        var parts = token.Expose().Split('.', 4);
        if (parts.Length != 3 || !CryptoProvider.TryDecode(parts[0], out var bytes) ||
            !CryptoProvider.TryDecode(parts[1], out var body) || parts[2].Length == 0 || !CryptoProvider.TryDecode(parts[2], out _)) throw Refused();
        try
        {
            JwsKey.ValidateJson(bytes);
            JwsKey.ValidateJson(body);
            if (JsonElement.Parse(body, new JsonDocumentOptions { AllowDuplicateProperties = false }).ValueKind != JsonValueKind.Object) throw Refused();
            var header = JsonElement.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
            if (header.ValueKind != JsonValueKind.Object || JwsKey.Text(header, "alg") is not { } alg || !allowed.Contains(alg) ||
                header.TryGetProperty("kid", out _) && JwsKey.Text(header, "kid") is null ||
                header.TryGetProperty("crit", out _) || header.TryGetProperty("b64", out _) ||
                (accessTypes != null ? !accessTypes.Contains(JwsKey.Text(header, "typ")) :
                header.TryGetProperty("typ", out _) && JwsKey.Text(header, "typ")?.ToUpperInvariant() is not ("JWT" or "APPLICATION/JWT") &&
                (!logout || JwsKey.Text(header, "typ")?.ToUpperInvariant() is not ("LOGOUT+JWT" or "APPLICATION/LOGOUT+JWT"))))
                throw Refused();
            return header;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException) { throw Refused(); }
    }

    internal static bool Candidate(JsonElement jwk, JsonElement header)
    {
        if (jwk.ValueKind != JsonValueKind.Object || JwsKey.Text(header, "kid") is { } kid && kid != JwsKey.Text(jwk, "kid") ||
            jwk.TryGetProperty("use", out _) && JwsKey.Text(jwk, "use") != "sig" ||
            jwk.TryGetProperty("key_ops", out var ops) && (ops.ValueKind != JsonValueKind.Array ||
            !ops.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == "verify"))) return false;
        var alg = JwsKey.Text(header, "alg");
        if (jwk.TryGetProperty("alg", out _) && JwsKey.Text(jwk, "alg") != alg) return false;
        return alg switch
        {
            "ES256" => JwsKey.Text(jwk, "kty") == "EC" && JwsKey.Text(jwk, "crv") == "P-256",
            "RS256" => JwsKey.Text(jwk, "kty") == "RSA" && JwsKey.Text(jwk, "n") is { } n && CryptoProvider.TryDecode(n, out var bytes)
                && bytes.Length >= 256 && bytes[0] != 0 && (bytes.Length > 256 || bytes[0] >= 128),
            "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" => JwsKey.Text(jwk, "kty") == "AKP" && JwsKey.Text(jwk, "alg") == alg,
            _ => false
        };
    }

    internal static JwsKey? TryImport(JsonElement jwk)
    {
        try { return JwsKey.ImportPublic(jwk); }
        catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException or NotSupportedException) { return null; }
    }

    internal JsonElement Verify(Secret token, JsonElement keys, IReadOnlySet<string> allowed, Secret? nonce = null, JsonElement? original = null, bool logout = false)
    {
        var (claims, _) = VerifySignature(token, keys, allowed, logout);
        CheckClaims(claims, nonce, original, logout);
        return claims;
    }

    // Directory-scoped providers must bind the issuer to the key that actually verified.
    internal (JsonElement Claims, JsonElement Signer) VerifySignature(Secret token, JsonElement keys, IReadOnlySet<string> allowed, bool logout = false)
    {
        var header = Header(token, allowed, logout: logout);
        if (keys.ValueKind != JsonValueKind.Array || keys.GetArrayLength() is 0 or > 128) throw Refused();
        foreach (var jwk in keys.EnumerateArray())
        {
            if (!Candidate(jwk, header)) continue;
            using var key = TryImport(jwk);
            if (key == null) continue;
            if (key.Verify(token, Clock, TimeSpan.FromSeconds(ToleranceSeconds)) is { } claims)
            {
                return (claims, jwk);
            }
        }
        throw Refused();
    }

    internal void CheckClaims(JsonElement claims, Secret? nonce, JsonElement? original, bool logout)
    {
        var now = Clock.GetUtcNow().ToUnixTimeSeconds();
        var skew = ToleranceSeconds;
        bool Timely(JsonElement date)
        {
            if (date.ValueKind != JsonValueKind.Number) return false;
            if (date.GetDouble() <= now + skew) return true;
            throw logout ? Refused() : EndpointHttp.Invalid(NotYetValid);
        }
        var subject = JwsKey.Text(claims, "sub");
        var issuer = JwsKey.Text(claims, "iss");
        if (string.IsNullOrEmpty(Issuer) || string.IsNullOrEmpty(ClientId) || string.IsNullOrEmpty(issuer)) throw Refused();
        if (issuer != Issuer && issuer != AlternateIssuer) throw logout ? Refused() : EndpointHttp.Invalid(IssuerMismatch);
        if (!logout && string.IsNullOrEmpty(subject) ||
            !claims.TryGetProperty("exp", out var exp) || Expiry.IsJwtExpired(now, exp, true, TimeSpan.FromSeconds(skew)) ||
            !claims.TryGetProperty("iat", out var iat) || !Timely(iat) ||
            claims.TryGetProperty("nbf", out var nbf) && !Timely(nbf) ||
            !claims.TryGetProperty("aud", out var aud)) throw Refused();
        bool multiple = false;
        if (aud.ValueKind == JsonValueKind.Array)
        {
            multiple = aud.GetArrayLength() > 1;
            if (!aud.EnumerateArray().All(x => x.ValueKind == JsonValueKind.String) || !aud.EnumerateArray().Any(x => x.GetString() == ClientId)) throw Refused();
        }
        else if (JwsKey.Text(claims, "aud") != ClientId) throw Refused();
        if (!logout && !IgnoreAuthorizedParty && (multiple || claims.TryGetProperty("azp", out _)) && JwsKey.Text(claims, "azp") != ClientId) throw Refused();
        if (nonce is not null && (JwsKey.Text(claims, "nonce") is not { } value || value == Secret.Placeholder || !nonce.Matches(new Secret(value)))) throw Refused();
        if (original is { } previous && (JwsKey.Text(previous, "iss") != issuer || JwsKey.Text(previous, "sub") != subject)) throw Refused();
    }
}
