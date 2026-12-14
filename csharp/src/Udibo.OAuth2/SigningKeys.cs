using System.Buffers.Text;
using System.Security.Cryptography;
using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Validated signing material. Only the public JWK is exposed by default.</summary>
/// <example><code>
/// static SigningKeys ForTests() =&gt; new([SigningKey.Generate(SigningAlgorithm.ES256)]);
/// </code></example>
public sealed class SigningKey
{
    private readonly Secret material;
    private SigningKey(Secret material, string id, string algorithm, JsonElement publicKey)
    {
        this.material = material;
        KeyId = id;
        Algorithm = algorithm;
        PublicJwk = publicKey;
    }
    /// <summary>Stable identifier stamped into JWS headers.</summary>
    public string KeyId { get; }
    /// <summary>JOSE signature algorithm bound to this key.</summary>
    public string Algorithm { get; }
    /// <summary>Public verification parameters, omitting private and application fields.</summary>
    public JsonElement PublicJwk { get; }

    /// <summary>Imports a private signing JWK and verifies the public parameters. A missing kid defaults to the RFC 7638 thumbprint.</summary>
    public static SigningKey Import(Secret privateJwk)
    {
        using var key = JwsKey.ImportPrivate(privateJwk);
        using var doc = JsonDocument.Parse(privateJwk.Expose(), new JsonDocumentOptions { AllowDuplicateProperties = false });
        var root = doc.RootElement;
        var id = root.TryGetProperty("kid", out var kid) ? kid.GetString() : Jwk.Thumbprint(root);
        if (string.IsNullOrWhiteSpace(id)) throw new ArgumentException("A signing key requires a nonempty kid.", nameof(privateJwk));
        var normalized = JsonNode.Parse(root.GetRawText())!.AsObject();
        normalized["kid"] = id;
        normalized["alg"] = key.Algorithm;
        var fields = new JsonObject { ["alg"] = key.Algorithm, ["use"] = "sig", ["kid"] = id };
        string[] names = key.Algorithm switch { "ES256" => ["kty", "crv", "x", "y"], "RS256" => ["kty", "n", "e"], _ => ["kty", "pub"] };
        foreach (var name in names) fields.Add(name, root.GetProperty(name).GetString());
        return new(new(normalized.ToJsonString()), id, key.Algorithm, JsonElement.Parse(fields.ToJsonString()));
    }

    /// <summary>Generates signing material and a random key identifier. Persist ExportPrivate before serving tokens.</summary>
    public static SigningKey Generate(SigningAlgorithm algorithm = SigningAlgorithm.ES256)
    {
        var fields = new JsonObject { ["kid"] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16)) };
        void Put(string name, byte[] value)
        {
            try { fields.Add(name, Base64Url.EncodeToString(value)); }
            finally { CryptographicOperations.ZeroMemory(value); }
        }
        if (algorithm == SigningAlgorithm.ES256)
        {
            using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var point = ec.ExportParameters(true);
            fields["kty"] = "EC"; fields["crv"] = "P-256";
            Put("d", point.D!); Put("x", point.Q.X!); Put("y", point.Q.Y!);
        }
        else if (algorithm == SigningAlgorithm.RS256)
        {
            using var rsa = RSA.Create(2048);
            var parts = rsa.ExportParameters(true);
            fields["kty"] = "RSA";
            Put("d", parts.D!); Put("p", parts.P!); Put("q", parts.Q!); Put("dp", parts.DP!);
            Put("dq", parts.DQ!); Put("qi", parts.InverseQ!); Put("n", parts.Modulus!); Put("e", parts.Exponent!);
        }
        else
        {
            var variant = algorithm switch
            {
                SigningAlgorithm.MLDsa44 => MLDsaAlgorithm.MLDsa44,
                SigningAlgorithm.MLDsa65 => MLDsaAlgorithm.MLDsa65,
                SigningAlgorithm.MLDsa87 => MLDsaAlgorithm.MLDsa87,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
            };
            if (!MLDsa.IsSupported) throw new PlatformNotSupportedException("ML-DSA is unavailable on this platform.");
            using var ml = MLDsa.GenerateKey(variant);
            fields["kty"] = "AKP"; fields["alg"] = variant.Name;
            Put("priv", ml.ExportMLDsaPrivateSeed()); Put("pub", ml.ExportMLDsaPublicKey());
        }
        return Import(new(fields.ToJsonString()));
    }

    /// <summary>Exports the protected private JWK for storage in an application key vault.</summary>
    public Secret ExportPrivate() => material;

    private JsonElement Header(string type) => JsonElement.Parse(new JsonObject { ["typ"] = type, ["kid"] = KeyId, ["alg"] = Algorithm }.ToJsonString());

    internal int CompactLength(JsonObject claims, string type)
    {
        int bytes = Algorithm switch
        {
            "ES256" => 64,
            "RS256" => Base64Url.DecodeFromChars(PublicJwk.GetProperty("n").GetString()!).Length,
            "ML-DSA-44" => MLDsaAlgorithm.MLDsa44.SignatureSizeInBytes,
            "ML-DSA-65" => MLDsaAlgorithm.MLDsa65.SignatureSizeInBytes,
            "ML-DSA-87" => MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes,
            _ => throw new InvalidOperationException()
        };
        return checked(JwsKey.Segment(Header(type)).Length + JwsKey.Segment(JsonElement.Parse(claims.ToJsonString())).Length + 2 + Base64Url.GetEncodedLength(bytes));
    }

    internal Secret Sign(JsonObject claims, string type)
    {
        using var key = JwsKey.ImportPrivate(material);
        return key.Sign(Header(type), JsonElement.Parse(claims.ToJsonString()));
    }
}

/// <summary>One immutable generation of signing keys, with retired public keys retained during rotation.</summary>
/// <example><code>
/// static SigningKeys ForTests() =&gt; new([SigningKey.Generate(SigningAlgorithm.ES256)]);
/// </code></example>
public sealed class SigningKeys
{
    private readonly ImmutableArray<SigningKey> current;
    /// <summary>One current key per algorithm, default first. Previous keys remain published until callers replace this snapshot.</summary>
    public SigningKeys(IEnumerable<SigningKey> current, IEnumerable<SigningKey>? previous = null)
    {
        ArgumentNullException.ThrowIfNull(current);
        this.current = [.. current];
        if (this.current.Length == 0) throw new ArgumentException("Supply a current signing key.", nameof(current));
        var keys = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
        var algorithms = new HashSet<string>(StringComparer.Ordinal);
        foreach (var key in this.current)
        {
            ArgumentNullException.ThrowIfNull(key);
            if (!algorithms.Add(key.Algorithm) || !keys.TryAdd(key.KeyId, key.PublicJwk)) throw new ArgumentException("Duplicate current algorithm or key identifier.", nameof(current));
        }
        foreach (var key in previous ?? [])
        {
            ArgumentNullException.ThrowIfNull(key);
            if (!keys.TryAdd(key.KeyId, key.PublicJwk) && !JsonElement.DeepEquals(keys[key.KeyId], key.PublicJwk))
                throw new ArgumentException("Key identifier reused for different material.", nameof(previous));
        }
        if (keys.Count > 128) throw new ArgumentException("At most 128 public keys may be published.", nameof(previous));
        PublicKeys = [.. keys.Values];
        Algorithms = [.. this.current.Select(k => k.Algorithm)];
    }
    /// <summary>Current algorithms in preference order.</summary>
    public ImmutableArray<string> Algorithms { get; }
    /// <summary>Current and retired public JWKs, in publication order.</summary>
    public ImmutableArray<JsonElement> PublicKeys { get; }
    /// <summary>Returns the default key or the active key for the requested algorithm. Refuses an unavailable algorithm.</summary>
    public SigningKey Select(SigningAlgorithm? algorithm = null)
    {
        if (algorithm == null) return current[0];
        var name = Name(algorithm.Value);
        return current.FirstOrDefault(k => k.Algorithm == name) ?? throw new OAuth2Exception(ErrorCode.ServerError);
    }

    internal static string Name(SigningAlgorithm algorithm) => algorithm switch
    {
        SigningAlgorithm.ES256 => "ES256",
        SigningAlgorithm.RS256 => "RS256",
        SigningAlgorithm.MLDsa44 => "ML-DSA-44",
        SigningAlgorithm.MLDsa65 => "ML-DSA-65",
        SigningAlgorithm.MLDsa87 => "ML-DSA-87",
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };
}
