using System.Text;

namespace Udibo.OAuth2;

/// <summary>Wire text and numeric parameters shared by OAuth endpoints.</summary>
/// <example><code>
/// static long? Seconds(string value) =&gt; ProtocolText.ParseNonNegativeInteger(value);
/// </code></example>
public static class ProtocolText
{
    /// <summary>Reads ASCII decimal digits in the nonnegative I-JSON integer range, returning null on failure.</summary>
    public static long? ParseNonNegativeInteger(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (text.Length == 0) return null;
        long value = 0;
        foreach (char c in text)
        {
            if (!char.IsAsciiDigit(c)) return null;
            value = value * 10 + (c - '0');
            if (value > 9007199254740991) return null;
        }
        return value;
    }

    /// <summary>Decodes form bytes in wire order with repeats and empty values preserved. Treat the returned pairs as sensitive.</summary>
    public static IReadOnlyList<KeyValuePair<string, string>> DecodeForm(ReadOnlySpan<byte> body)
    {
        var result = new List<KeyValuePair<string, string>>();
        foreach (var range in body.Split((byte)'&'))
        {
            var pair = body[range];
            if (pair.IsEmpty) continue;
            int equals = pair.IndexOf((byte)'=');
            result.Add(equals < 0 ? new(Decode(pair), "") : new(Decode(pair[..equals]), Decode(pair[(equals + 1)..])));
        }
        return result.AsReadOnly();
    }

    private static string Decode(ReadOnlySpan<byte> input)
    {
        var bytes = input.ToArray();
        int length = 0;
        for (int i = 0; i < input.Length; i++)
        {
            byte c = input[i];
            if (c == '%' && i + 2 < input.Length && char.IsAsciiHexDigit((char)input[i + 1]) && char.IsAsciiHexDigit((char)input[i + 2]))
            {
                c = (byte)(Uri.FromHex((char)input[i + 1]) * 16 + Uri.FromHex((char)input[i + 2]));
                i += 2;
            }
            else if (c == '+') c = (byte)' ';
            bytes[length++] = c;
        }
        return Encoding.UTF8.GetString(bytes.AsSpan(0, length));
    }
}
