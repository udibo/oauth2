namespace Udibo.OAuth2;

/// <summary>A case-sensitive OAuth response type. Recognition does not enable a flow.</summary>
/// <example><code>
/// static bool IsCode(ResponseType response) =&gt; response == ResponseType.Code;
/// </code></example>
[System.Text.Json.Serialization.JsonConverter(typeof(ResponseTypeConverter))]
public readonly record struct ResponseType
{
    private readonly string? value;
    private ResponseType(string value) => this.value = value;

    /// <summary>Parses RFC 6749 response names separated by single spaces.</summary>
    public static ResponseType Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        foreach (var part in text.Split(' '))
            if (part.Length == 0 || part.Any(c => !char.IsAsciiLetterOrDigit(c) && c != '_'))
                throw new FormatException("Invalid response type.");
        return new(text);
    }

    /// <summary>The authorization code response.</summary>
    public static ResponseType Code { get; } = new("code");
    /// <summary>The token response.</summary>
    public static ResponseType Token { get; } = new("token");
    /// <summary>The ID token response.</summary>
    public static ResponseType IdToken { get; } = new("id_token");
    /// <summary>The response without tokens or a code.</summary>
    public static ResponseType None { get; } = new("none");
    /// <summary>Whether the library names this response type.</summary>
    public bool IsKnown => this == Code || this == Token || this == IdToken || this == None;
    /// <summary>Returns the original spelling or empty text for the default value.</summary>
    public override string ToString() => value ?? string.Empty;
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "Constructed through JsonConverterAttribute.")]
internal sealed class ResponseTypeConverter() : WireConverter<ResponseType>(ResponseType.Parse);
