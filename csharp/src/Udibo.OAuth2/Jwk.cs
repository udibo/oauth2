using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>Public JSON Web Key identifiers.</summary>
/// <example><code>
/// static string KeyId(System.Text.Json.JsonElement key) =&gt; Jwk.Thumbprint(key);
/// </code></example>
public static class Jwk
{
    /// <summary>Computes an RFC 7638 SHA-256 thumbprint over the required public members only.</summary>
    /// <exception cref="FormatException">The key type is unsupported or a required member is missing or malformed.</exception>
    public static string Thumbprint(JsonElement key)
    {
        if (key.ValueKind != JsonValueKind.Object) throw new FormatException("Expected a JWK object.");
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var field in key.EnumerateObject())
            if (!names.Add(field.Name)) throw new FormatException("Repeated JWK member.");
        string Member(string name) =>
            key.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString()! : throw new FormatException("Missing or malformed JWK member.");
        string[] required = Member("kty") switch
        {
            "RSA" => ["e", "kty", "n"],
            "EC" => ["crv", "kty", "x", "y"],
            "OKP" => ["crv", "kty", "x"],
            "AKP" => ["alg", "kty", "pub"],
            _ => throw new FormatException("Unsupported JWK key type.")
        };
        var canonical = new ArrayBufferWriter<byte>();
        using (var writer = new Utf8JsonWriter(canonical, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            writer.WriteStartObject();
            foreach (var name in required) writer.WriteString(name, Member(name));
            writer.WriteEndObject();
        }
        return Base64Url.EncodeToString(SHA256.HashData(canonical.WrittenSpan));
    }
}
