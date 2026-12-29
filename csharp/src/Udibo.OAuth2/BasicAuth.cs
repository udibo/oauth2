using System.Text;

namespace Udibo.OAuth2;

/// <summary>HTTP Basic client credentials encoded as specified in RFC 6749 section 2.3.1.</summary>
/// <example><code>
/// static BasicAuth Credentials(string clientId, Secret secret) =&gt; new(clientId, secret);
/// </code></example>
public sealed class BasicAuth
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    /// <summary>Creates credentials. A syntactically empty password cannot authenticate a client.</summary>
    public BasicAuth(string name, Secret password)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        _ = StrictUtf8.GetByteCount(name);
        ArgumentNullException.ThrowIfNull(password);
        Name = name;
        Password = password;
    }

    /// <summary>Decoded client identifier.</summary>
    public string Name { get; }
    /// <summary>Decoded client secret.</summary>
    public Secret Password { get; }

    internal static string Form(string value) => Uri.EscapeDataString(value).Replace("%20", "+", StringComparison.Ordinal)
        .Replace("%2A", "*", StringComparison.Ordinal).Replace("~", "%7E", StringComparison.Ordinal);

    /// <summary>Builds a sensitive Authorization header for transmission.</summary>
    public Secret Encode()
    {
        var bytes = Encoding.ASCII.GetBytes(Form(Name) + ":" + Form(Password.Expose()));
        return new("Basic " + Convert.ToBase64String(bytes));
    }

    /// <summary>Reads a Basic header or returns null when its syntax is invalid.</summary>
    public static BasicAuth? ParseOrNull(string? authorization) => ParseOrNull(authorization, out _);

    /// <summary>Reads an OAuth client credential or throws a local invalid_client error.
    /// Parsing does not authenticate the client.</summary>
    public static BasicAuth Parse(string? authorization) =>
        ParseOrNull(authorization, out var failure) ?? throw new OAuth2Exception(ErrorCode.InvalidClient,
            new() { Message = string.IsNullOrEmpty(authorization) ? "authorization header required" : failure });

    internal static BasicAuth? ParseOrNull(string? authorization, out string failure)
    {
        failure = "unsupported authorization header";
        var header = authorization?.Trim(' ');
        if (header is null || !header.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase)) return null;
        var text = header[6..].TrimStart(' ');
        var unpadded = text.TrimEnd('=');
        if (unpadded.Length == 0 || unpadded.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-' or '.' or '~' or '+' or '/'))) return null;
        failure = "authorization header is not correctly encoded";
        if (!text.EndsWith('=') && text.Length % 4 is 2 or 3) text += new string('=', 4 - text.Length % 4);
        // Basic alone uses forgiving base64. .NET 11 rejects nonzero unused bits.
        if (text.EndsWith('='))
        {
            const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            int padding = text.EndsWith("==", StringComparison.Ordinal) ? 2 : 1;
            int last = text.Length - padding - 1;
            if (last < 0) return null;
            int index = Alphabet.IndexOf(text[last], StringComparison.Ordinal);
            if (index < 0) return null;
            int mask = padding == 2 ? 0x30 : 0x3c;
            text = string.Concat(text.AsSpan(0, last), Alphabet[index & mask].ToString(), text.AsSpan(last + 1));
        }
        string decoded;
        try { decoded = Encoding.Latin1.GetString(Convert.FromBase64String(text)); }
        catch (FormatException) { return null; }
        failure = "authorization header is malformed";
        int colon = decoded.IndexOf(':', StringComparison.Ordinal);
        if (colon <= 0 || decoded.AsSpan(colon + 1).ContainsAny('\r', '\n')) return null;
        string password = Decode(decoded[(colon + 1)..]);
        failure = "client authentication failed";
        if (password == Secret.Placeholder) return null;
        return new(Decode(decoded[..colon]), new Secret(password));
    }

    private static string Decode(string part)
    {
        // A malformed escape leaves the entire segment intact, including plus signs.
        var bytes = new List<byte>(part.Length);
        for (int i = 0; i < part.Length; i++)
        {
            char c = part[i];
            if (c == '%')
            {
                if (i + 2 >= part.Length || !Uri.IsHexDigit(part[i + 1]) || !Uri.IsHexDigit(part[i + 2])) return part;
                bytes.Add((byte)(Uri.FromHex(part[i + 1]) * 16 + Uri.FromHex(part[i + 2])));
                i += 2;
            }
            else if (c <= 127) bytes.Add((byte)(c == '+' ? ' ' : c));
            else bytes.AddRange(StrictUtf8.GetBytes(c.ToString()));
        }
        try { return StrictUtf8.GetString(bytes.ToArray()); }
        catch (DecoderFallbackException) { return part; }
    }
}
