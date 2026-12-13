using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Udibo.OAuth2;

/// <summary>A credential whose default text and JSON representations are redacted.</summary>
[DebuggerDisplay("[REDACTED]")]
[JsonConverter(typeof(SecretConverter))]
public sealed class Secret
{
    /// <summary>Diagnostic text that can never serve as a credential.</summary>
    public const string Placeholder = "[REDACTED]";
    private static readonly UTF8Encoding Utf8 = new(false, true);
    [DebuggerBrowsable(DebuggerBrowsableState.Never)]
    private readonly string value;

    /// <summary>Wraps text, refusing the redaction placeholder and malformed Unicode.</summary>
    public Secret(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value == Placeholder) throw new ArgumentException("A redacted value is not a credential.", nameof(value));
        _ = Utf8.GetByteCount(value);
        this.value = value;
    }

    /// <summary>Reads the credential explicitly for a wire protocol or persistence.</summary>
    public string Expose() => value;

    /// <summary>Checks a nonempty credential in fixed time for equal UTF-8 lengths.</summary>
    public bool Matches(Secret other)
    {
        ArgumentNullException.ThrowIfNull(other);
        if (value.Length == 0 || other.value.Length == 0) return false;
        byte[] first = Utf8.GetBytes(value);
        byte[] second = Utf8.GetBytes(other.value);
        try { return CryptographicOperations.FixedTimeEquals(first, second); }
        finally
        {
            CryptographicOperations.ZeroMemory(first);
            CryptographicOperations.ZeroMemory(second);
        }
    }

    /// <summary>Compares an untrusted lookup value in fixed time for equal UTF-8 lengths. Rejects malformed or redacted input.</summary>
    public bool MatchesPresented(string? presented)
    {
        if (string.IsNullOrEmpty(presented) || presented == Placeholder) return false;
        try { return Matches(new Secret(presented)); }
        catch (EncoderFallbackException) { return false; }
    }

    /// <summary>Returns the redaction placeholder.</summary>
    public override string ToString() => Placeholder;
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "Constructed through JsonConverterAttribute.")]
internal sealed class SecretConverter : JsonConverter<Secret>
{
    public override void Write(Utf8JsonWriter writer, Secret value, JsonSerializerOptions options) =>
        writer.WriteStringValue(Secret.Placeholder);
    public override Secret Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        throw new JsonException("Credentials require explicit decoding.");
}
