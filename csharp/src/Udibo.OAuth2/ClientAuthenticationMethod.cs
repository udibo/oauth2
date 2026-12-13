namespace Udibo.OAuth2;

/// <summary>A case-sensitive ClientAuthenticationMethod value preserving extension spellings.</summary>
/// <example><code>
/// static bool UsedBasic(AuthenticatedClient&lt;IClient&gt; caller) =&gt;
///     caller.Method == ClientAuthenticationMethod.ClientSecretBasic;
/// </code></example>
[System.Text.Json.Serialization.JsonConverter(typeof(ClientAuthenticationMethodConverter))]
public readonly record struct ClientAuthenticationMethod
{
    private readonly string? value;
    private ClientAuthenticationMethod(string value) => this.value = value;

    /// <summary>Parses a nonempty string of visible ASCII characters.</summary>
    public static ClientAuthenticationMethod Parse(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0 || text.Any(c => c is < '!' or > '~')) throw new FormatException("Invalid ClientAuthenticationMethod.");
        return new(text);
    }

    /// <summary>A public client identified without a credential.</summary>
    public static ClientAuthenticationMethod None { get; } = new("none");
    /// <summary>A nonempty client secret sent through HTTP Basic.</summary>
    public static ClientAuthenticationMethod ClientSecretBasic { get; } = new("client_secret_basic");
    /// <summary>A nonempty client secret sent through the request form.</summary>
    public static ClientAuthenticationMethod ClientSecretPost { get; } = new("client_secret_post");
    /// <summary>Whether the library names this method.</summary>
    public bool IsKnown => this == None || this == ClientSecretBasic || this == ClientSecretPost;
    /// <summary>Returns the original spelling or an empty string for the default value.</summary>
    public override string ToString() => value ?? string.Empty;
}

[System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1812", Justification = "Constructed through JsonConverterAttribute.")]
internal sealed class ClientAuthenticationMethodConverter() : WireConverter<ClientAuthenticationMethod>(ClientAuthenticationMethod.Parse);
