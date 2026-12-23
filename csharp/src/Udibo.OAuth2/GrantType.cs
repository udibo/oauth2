namespace Udibo.OAuth2;

/// <summary>A case-sensitive GrantType value preserving extension spellings.</summary>
/// <example><code>
/// static bool MachineClient(GrantType grant) =&gt; grant == GrantType.ClientCredentials;
/// </code></example>
[System.Text.Json.Serialization.JsonConverter(typeof(GrantTypeConverter))]
public readonly record struct GrantType
{
    private readonly string? value;
    private GrantType(string value) => this.value = value;

    /// <summary>Parses a nonempty string of visible ASCII characters.</summary>
    public static GrantType Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return TryParse(text, out var grant) ? grant : throw new FormatException("Invalid GrantType.");
    }

    /// <summary>Accepts a nonempty visible ASCII token, including an extension grant.</summary>
    public static bool TryParse(string? text, out GrantType grant)
    {
        grant = default;
        if (string.IsNullOrEmpty(text) || text.Any(c => c is < '!' or > '~')) return false;
        grant = new(text);
        return true;
    }

    /// <summary>The <c>authorization_code</c> value.</summary>
    public static GrantType AuthorizationCode { get; } = new("authorization_code");
    /// <summary>The <c>client_credentials</c> value.</summary>
    public static GrantType ClientCredentials { get; } = new("client_credentials");
    /// <summary>The <c>password</c> value.</summary>
    public static GrantType Password { get; } = new("password");
    /// <summary>The <c>refresh_token</c> value.</summary>
    public static GrantType RefreshToken { get; } = new("refresh_token");
    /// <summary>The <c>urn:ietf:params:oauth:grant-type:device_code</c> value.</summary>
    public static GrantType DeviceCode { get; } = new("urn:ietf:params:oauth:grant-type:device_code");
    /// <summary>The <c>urn:ietf:params:oauth:grant-type:token-exchange</c> value.</summary>
    public static GrantType TokenExchange { get; } = new("urn:ietf:params:oauth:grant-type:token-exchange");
    /// <summary>Whether the library names this value.</summary>
    public bool IsKnown => this == AuthorizationCode || this == ClientCredentials || this == Password || this == RefreshToken || this == DeviceCode || this == TokenExchange;
    /// <summary>Returns the original spelling or an empty string for the default value.</summary>
    public override string ToString() => value ?? string.Empty;
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "Constructed through JsonConverterAttribute.")]
internal sealed class GrantTypeConverter() : WireConverter<GrantType>(GrantType.Parse);
