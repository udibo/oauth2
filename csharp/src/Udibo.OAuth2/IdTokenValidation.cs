using System.Security.Cryptography;
using System.Text.Json;

namespace Udibo.OAuth2;

internal sealed record IdTokenValidation(string Issuer, string ClientId, TimeProvider Clock)
{
    private static string? Text(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String ? field.GetString() : null;

    private static UpstreamOAuth2Exception Refused() => EndpointHttp.Invalid("The ID token did not verify.");

    internal static JsonElement Header(Secret token, IReadOnlySet<string> allowed, bool accessToken = false)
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
            if (header.ValueKind != JsonValueKind.Object || Text(header, "alg") is not { } alg || !allowed.Contains(alg) ||
                header.TryGetProperty("kid", out _) && Text(header, "kid") is null ||
                header.TryGetProperty("crit", out _) || header.TryGetProperty("b64", out _) ||
                (accessToken ? Text(header, "typ")?.ToUpperInvariant() is not ("AT+JWT" or "APPLICATION/AT+JWT") :
                header.TryGetProperty("typ", out _) && Text(header, "typ")?.ToUpperInvariant() is not ("JWT" or "APPLICATION/JWT")))
                throw Refused();
            return header;
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException) { throw Refused(); }
    }

    internal static bool Candidate(JsonElement jwk, JsonElement header)
    {
        if (jwk.ValueKind != JsonValueKind.Object || Text(header, "kid") is { } kid && kid != Text(jwk, "kid") ||
            jwk.TryGetProperty("use", out _) && Text(jwk, "use") != "sig" ||
            jwk.TryGetProperty("key_ops", out var ops) && (ops.ValueKind != JsonValueKind.Array ||
            !ops.EnumerateArray().Any(x => x.ValueKind == JsonValueKind.String && x.GetString() == "verify"))) return false;
        var alg = Text(header, "alg");
        if (jwk.TryGetProperty("alg", out _) && Text(jwk, "alg") != alg) return false;
        return alg switch
        {
            "ES256" => Text(jwk, "kty") == "EC" && Text(jwk, "crv") == "P-256",
            "RS256" => Text(jwk, "kty") == "RSA" && Text(jwk, "n") is { } n && CryptoProvider.TryDecode(n, out var bytes)
                && bytes.Length >= 256 && bytes[0] != 0 && (bytes.Length > 256 || bytes[0] >= 128),
            "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" => Text(jwk, "kty") == "AKP" && Text(jwk, "alg") == alg,
            _ => false
        };
    }

    internal static JwsKey? TryImport(JsonElement jwk)
    {
        try { return JwsKey.ImportPublic(jwk); }
        catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException or NotSupportedException) { return null; }
    }

    internal JsonElement Verify(Secret token, JsonElement keys, IReadOnlySet<string> allowed, Secret? nonce = null, JsonElement? original = null)
    {
        var header = Header(token, allowed);
        if (keys.ValueKind != JsonValueKind.Array || keys.GetArrayLength() is 0 or > 128) throw Refused();
        foreach (var jwk in keys.EnumerateArray())
        {
            if (!Candidate(jwk, header)) continue;
            using var key = TryImport(jwk);
            if (key == null) continue;
            if (key.Verify(token, Clock, TimeSpan.FromSeconds(ProtocolDefaults.IdTokenClockTolerance)) is { } claims)
            {
                CheckClaims(claims, nonce, original);
                return claims;
            }
        }
        throw Refused();
    }

    private void CheckClaims(JsonElement claims, Secret? nonce, JsonElement? original)
    {
        var now = Clock.GetUtcNow().ToUnixTimeSeconds();
        var skew = ProtocolDefaults.IdTokenClockTolerance;
        bool Timely(JsonElement date) => date.ValueKind == JsonValueKind.Number && date.GetDouble() <= now + skew;
        if (string.IsNullOrEmpty(Issuer) || string.IsNullOrEmpty(ClientId) || Text(claims, "iss") != Issuer ||
            Text(claims, "sub") is not { Length: > 0 } subject ||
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
        else if (Text(claims, "aud") != ClientId) throw Refused();
        if ((multiple || claims.TryGetProperty("azp", out _)) && Text(claims, "azp") != ClientId) throw Refused();
        if (nonce is not null && (Text(claims, "nonce") is not { } value || value == Secret.Placeholder || !nonce.Matches(new Secret(value)))) throw Refused();
        if (original is { } previous && (Text(previous, "iss") != Issuer || Text(previous, "sub") != subject)) throw Refused();
    }
}
