namespace Udibo.OAuth2;

/// <summary>A case-sensitive TokenTypeHint value preserving extension spellings.</summary>
/// <example><code>
/// static bool IsRefresh(TokenTypeHint hint) =&gt; hint == TokenTypeHint.RefreshToken;
/// </code></example>
[System.Text.Json.Serialization.JsonConverter(typeof(TokenTypeHintConverter))]
public readonly record struct TokenTypeHint
{
    private readonly string? value;
    private TokenTypeHint(string value) => this.value = value;

    /// <summary>Parses a nonempty string of visible ASCII characters.</summary>
    public static TokenTypeHint Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0 || text.Any(c => c is < '!' or > '~')) throw new FormatException("Invalid TokenTypeHint.");
        return new(text);
    }

    /// <summary>The <c>access_token</c> value.</summary>
    public static TokenTypeHint AccessToken { get; } = new("access_token");
    /// <summary>The <c>refresh_token</c> value.</summary>
    public static TokenTypeHint RefreshToken { get; } = new("refresh_token");
    /// <summary>Whether the library names this value.</summary>
    public bool IsKnown => this == AccessToken || this == RefreshToken;
    /// <summary>Returns the original spelling or an empty string for the default value.</summary>
    public override string ToString() => value ?? string.Empty;
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "Constructed through JsonConverterAttribute.")]
internal sealed class TokenTypeHintConverter() : WireConverter<TokenTypeHint>(TokenTypeHint.Parse);
