using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>A single algorithm-bound key for signing or verifying compact JWTs. Dispose after use.</summary>
/// <example><code>
/// static JwsKey VerificationKey(System.Text.Json.JsonElement key) =&gt; JwsKey.ImportPublic(key);
/// </code></example>
public sealed class JwsKey : IDisposable
{
    private readonly IDisposable key;
    private readonly Lock gate = new();
    private readonly bool canSign;

    internal static JwsKey OwnP256(ECDsa key) => new(key, "ES256", true);

    private JwsKey(IDisposable key, string algorithm, bool canSign)
    {
        this.key = key;
        Algorithm = algorithm;
        this.canSign = canSign;
    }

    /// <summary>The algorithm selected when importing this key.</summary>
    public string Algorithm { get; }

    /// <summary>Imports the public portion of an explicitly trusted JWK for verification.</summary>
    public static JwsKey ImportPublic(JsonElement jwk) => Import(jwk, false);

    /// <summary>Imports a signing JWK from a protected JSON string.</summary>
    public static JwsKey ImportPrivate(Secret jwk)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        using var document = JsonDocument.Parse(jwk.Expose(), new JsonDocumentOptions { AllowDuplicateProperties = false });
        return Import(document.RootElement, true);
    }

    internal static string? Text(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static JwsKey Import(JsonElement jwk, bool signing)
    {
        _ = Jwk.Thumbprint(jwk);
        string? alg = Text(jwk, "alg");
        if (jwk.TryGetProperty("use", out _) && Text(jwk, "use") != "sig")
            throw new ArgumentException("Expected a signature key.", nameof(jwk));
        if (jwk.TryGetProperty("key_ops", out var ops))
        {
            var allowed = new HashSet<string>(StringComparer.Ordinal);
            if (ops.ValueKind != JsonValueKind.Array || !ops.EnumerateArray().All(op =>
                op.ValueKind == JsonValueKind.String && op.GetString() is "sign" or "verify" && allowed.Add(op.GetString()!)) ||
                !allowed.Contains(signing ? "sign" : "verify"))
                throw new ArgumentException("Key operation not permitted.", nameof(jwk));
        }
        string algorithm = Text(jwk, "kty") switch
        {
            "EC" when Text(jwk, "crv") == "P-256" => "ES256",
            "RSA" => "RS256",
            "AKP" when alg is "ML-DSA-44" or "ML-DSA-65" or "ML-DSA-87" => alg,
            _ => throw new ArgumentException("Unsupported JWK.", nameof(jwk))
        };
        if (jwk.TryGetProperty("alg", out _) && algorithm != alg)
            throw new ArgumentException("Algorithm does not match key.", nameof(jwk));

        var sensitive = new List<byte[]>();
        byte[] Field(string name, bool secret = false)
        {
            if (Text(jwk, name) is not { Length: > 0 } text || !CryptoProvider.TryDecode(text, out var data))
                throw new FormatException("Missing or malformed JWK parameter.");
            if (secret) sensitive.Add(data);
            return data;
        }
        try
        {
            if (algorithm == "ES256")
            {
                var parameters = new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new ECPoint { X = Field("x"), Y = Field("y") },
                    D = signing ? Field("d", true) : null
                };
                if (parameters.Q.X.Length != 32 || parameters.Q.Y.Length != 32 || parameters.D is { Length: not 32 })
                    throw new ArgumentException("Invalid P-256 parameter length.", nameof(jwk));
                parameters.Validate();
                ECDsa? ec = null;
                try
                {
                    ec = ECDsa.Create(parameters);
                    if (signing)
                    {
                        using var verifier = ECDsa.Create(new ECParameters { Curve = parameters.Curve, Q = parameters.Q });
                        var challenge = RandomNumberGenerator.GetBytes(32);
                        if (!verifier.VerifyHash(challenge, ec.SignHash(challenge))) throw new CryptographicException("Inconsistent EC key.");
                    }
                    var result = new JwsKey(ec, algorithm, signing);
                    ec = null;
                    return result;
                }
                finally { ec?.Dispose(); }
            }
            if (algorithm == "RS256")
            {
                var modulus = Field("n");
                var exponent = Field("e");
                if (modulus.Length < 256 || modulus[0] == 0 || (modulus.Length == 256 && modulus[0] < 128) ||
                    exponent[0] == 0 || (exponent[^1] & 1) == 0 || (exponent.Length == 1 && exponent[0] < 3))
                    throw new ArgumentException("Invalid RSA key or modulus below 2048 bits.", nameof(jwk));
                var parameters = new RSAParameters { Modulus = modulus, Exponent = exponent };
                if (signing)
                {
                    parameters.D = Field("d", true);
                    parameters.P = Field("p", true);
                    parameters.Q = Field("q", true);
                    parameters.DP = Field("dp", true);
                    parameters.DQ = Field("dq", true);
                    parameters.InverseQ = Field("qi", true);
                }
                RSA? rsa = null;
                try
                {
                    rsa = RSA.Create(parameters);
                    if (signing)
                    {
                        using var verifier = RSA.Create(new RSAParameters { Modulus = modulus, Exponent = exponent });
                        var challenge = RandomNumberGenerator.GetBytes(32);
                        var proof = rsa.SignHash(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                        if (!verifier.VerifyHash(challenge, proof, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                            throw new CryptographicException("Inconsistent RSA key.");
                    }
                    var result = new JwsKey(rsa, algorithm, signing);
                    rsa = null;
                    return result;
                }
                finally { rsa?.Dispose(); }
            }
            var variant = algorithm switch
            {
                "ML-DSA-44" => MLDsaAlgorithm.MLDsa44,
                "ML-DSA-65" => MLDsaAlgorithm.MLDsa65,
                "ML-DSA-87" => MLDsaAlgorithm.MLDsa87,
                _ => throw new CryptographicException()
            };
            if (!MLDsa.IsSupported) throw new PlatformNotSupportedException("ML-DSA is unavailable on this platform.");
            var pub = Field("pub");
            if (!signing) return new(MLDsa.ImportMLDsaPublicKey(variant, pub), algorithm, false);
            var privateKey = MLDsa.ImportMLDsaPrivateSeed(variant, Field("priv", true));
            if (!privateKey.ExportMLDsaPublicKey().AsSpan().SequenceEqual(pub))
            {
                privateKey.Dispose();
                throw new ArgumentException("Inconsistent ML-DSA key.", nameof(jwk));
            }
            return new(privateKey, algorithm, true);
        }
        finally
        {
            foreach (var material in sensitive) CryptographicOperations.ZeroMemory(material);
        }
    }

    // JsonElement defers UTF-8 and surrogate validation until a string is read.
    internal static void ValidateJson(ReadOnlySpan<byte> json)
    {
        var reader = new Utf8JsonReader(json);
        while (reader.Read())
        {
            if (reader.TokenType is JsonTokenType.String or JsonTokenType.PropertyName) _ = reader.GetString();
            if (reader.TokenType == JsonTokenType.Number && (!reader.TryGetDouble(out var value) || Math.Abs(value) > 9007199254740991))
                throw new JsonException("Number outside the interoperable range.");
        }
    }

    internal static string Segment(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) throw new FormatException("JWT segments must be objects.");
        var bytes = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(bytes, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            element.WriteTo(writer);
        ValidateJson(bytes.WrittenSpan);
        using var checkedJson = JsonDocument.Parse(bytes.WrittenMemory, new() { AllowDuplicateProperties = false });
        return Base64Url.EncodeToString(bytes.WrittenSpan);
    }

    private bool ValidHeader(JsonElement header) => header.ValueKind == JsonValueKind.Object &&
        Text(header, "alg") == Algorithm && !header.TryGetProperty("crit", out _) && !header.TryGetProperty("b64", out _);

    /// <summary>Signs an object payload with a matching protected header and returns the compact JWT.</summary>
    public Secret Sign(JsonElement header, JsonElement payload)
    {
        if (!canSign) throw new InvalidOperationException("A signing key is required.");
        if (!ValidHeader(header)) throw new ArgumentException("Invalid protected header.", nameof(header));
        var input = Segment(header) + "." + Segment(payload);
        var data = Encoding.ASCII.GetBytes(input);
        byte[] signature;
        lock (gate)
        {
            signature = key switch
            {
                RSA rsa => rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                ECDsa ec => ec.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
                MLDsa ml => ml.SignData(data, []),
                _ => throw new CryptographicException()
            };
        }
        return new(input + "." + Base64Url.EncodeToString(signature));
    }

    /// <summary>Checks the signature and any supplied expiry. This alone does not validate a token for an API.</summary>
    public JsonElement? Verify(Secret token, TimeProvider clock, TimeSpan skew = default) =>
        VerifyCompact(token, clock, skew, false)?.Payload;

    internal JsonElement? VerifyLogoutHint(Secret token, TimeProvider clock) => VerifyCompact(token, clock, default, false, true)?.Payload;

    private (JsonElement Header, JsonElement Payload, long Now)? VerifyCompact(Secret token, TimeProvider clock, TimeSpan skew, bool requireExpiry, bool ignoreExpiry = false)
    {
        ArgumentNullException.ThrowIfNull(token);
        ArgumentNullException.ThrowIfNull(clock);
        if (canSign) throw new InvalidOperationException("Import a public key for verification.");
        ArgumentOutOfRangeException.ThrowIfLessThan(skew, TimeSpan.Zero);
        var parts = token.Expose().Split('.', 4);
        if (parts.Length != 3 || !CryptoProvider.TryDecode(parts[0], out var head) ||
            !CryptoProvider.TryDecode(parts[1], out var body) || !CryptoProvider.TryDecode(parts[2], out var signature)) return null;
        var options = new JsonDocumentOptions { AllowDuplicateProperties = false };
        JsonElement header;
        JsonElement payload;
        try
        {
            ValidateJson(head);
            header = JsonElement.Parse(head, options);
            if (!ValidHeader(header)) return null;
            var data = Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]);
            bool valid;
            lock (gate)
            {
                valid = key switch
                {
                    RSA rsa => signature.Length == rsa.KeySize / 8 && rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                    ECDsa ec => signature.Length == 64 && ec.VerifyData(data, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation),
                    MLDsa ml => signature.Length == ml.Algorithm.SignatureSizeInBytes && ml.VerifyData(data, signature, Array.Empty<byte>()),
                    _ => false
                };
            }
            if (!valid) return null;
            ValidateJson(body);
            payload = JsonElement.Parse(body, options);
            if (payload.ValueKind != JsonValueKind.Object) return null;
        }
        catch (Exception e) when (e is JsonException or CryptographicException or InvalidOperationException)
        {
            return null;
        }
        payload.TryGetProperty("exp", out var exp);
        long now = clock.GetUtcNow().ToUnixTimeSeconds();
        return !ignoreExpiry && Expiry.IsJwtExpired(now, exp, requireExpiry, skew) ? null : (header, payload, now);
    }

    /// <summary>Verifies an RFC 9068 JWT's signature, claims, issuer, audience and validity window.
    /// Applications must separately enforce sender binding, revocation and authorization.</summary>
    public JsonElement? VerifyAccessToken(Secret token, string issuer, string audience, TimeProvider clock, TimeSpan skew = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        ArgumentException.ThrowIfNullOrEmpty(audience);
        return VerifyAccessToken(token, issuer, new HashSet<string>(StringComparer.Ordinal) { audience }, clock, skew, AccessTokenTypes.Standard, "client_id", "jti");
    }

    internal JsonElement? VerifyAccessToken(Secret token, string issuer, IReadOnlySet<string> audiences, TimeProvider clock, TimeSpan skew, AccessTokenTypes types, string clientIdClaim, string tokenIdClaim)
    {
        ArgumentNullException.ThrowIfNull(clock);
        if (VerifyCompact(token, clock, skew, true) is not { } result) return null;
        var type = Text(result.Header, "typ");
        if (!types.Contains(type)) return null;
        var claims = result.Payload;
        if (Text(claims, "iss") != issuer || !claims.TryGetProperty("aud", out var aud)) return null;
        if (aud.ValueKind == JsonValueKind.Array)
        {
            if (!aud.EnumerateArray().All(v => v.ValueKind == JsonValueKind.String) ||
                !aud.EnumerateArray().Any(v => audiences.Contains(v.GetString()!))) return null;
        }
        else if (Text(claims, "aud") is not { } value || !audiences.Contains(value)) return null;
        if (string.IsNullOrEmpty(Text(claims, clientIdClaim)) || string.IsNullOrEmpty(Text(claims, "sub")) ||
            string.IsNullOrEmpty(Text(claims, tokenIdClaim)) || !claims.TryGetProperty("iat", out var iat) ||
            iat.ValueKind != JsonValueKind.Number || !iat.TryGetDouble(out double issued) || !double.IsFinite(issued)) return null;
        if (claims.TryGetProperty("nbf", out var nbf) && (nbf.ValueKind != JsonValueKind.Number ||
            !nbf.TryGetDouble(out var start) || !double.IsFinite(start) || result.Now < start - skew.TotalSeconds)) return null;
        if (claims.TryGetProperty("cnf", out var confirmation) &&
            (confirmation.ValueKind != JsonValueKind.Object || string.IsNullOrEmpty(Text(confirmation, "jkt")))) return null;
        var actor = claims;
        for (int depth = 1; actor.TryGetProperty("act", out actor); depth++)
            if (depth > 8 || actor.ValueKind != JsonValueKind.Object || string.IsNullOrEmpty(Text(actor, "sub")) ||
                string.IsNullOrEmpty(Text(actor, "client_id"))) return null;
        return claims.TryGetProperty("nonce", out _) || claims.TryGetProperty("at_hash", out _) ||
            claims.TryGetProperty("s_hash", out _) || claims.TryGetProperty("c_hash", out _) ? null : claims;
    }

    /// <summary>Releases the key.</summary>
    public void Dispose()
    {
        lock (gate) key.Dispose();
    }
}
