using System.Text.Json;
using System.Text.Json.Serialization;

namespace Udibo.OAuth2;

internal abstract class WireConverter<T>(Func<string, T> parse) : JsonConverter<T> where T : struct
{
    public sealed override T Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException();
        try { return parse(reader.GetString()!); }
        catch (FormatException e) { throw new JsonException("Invalid protocol value.", e); }
    }

    public sealed override void Write(Utf8JsonWriter writer, T value, JsonSerializerOptions options)
    {
        string? wire = value.ToString();
        if (string.IsNullOrEmpty(wire)) throw new JsonException("Uninitialized protocol value.");
        writer.WriteStringValue(wire);
    }
}
