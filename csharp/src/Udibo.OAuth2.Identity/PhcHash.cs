using System.Collections.Immutable;
using System.Globalization;

namespace Udibo.OAuth2.Identity;

/// <summary>Decoded password hash string for migration. Parsing describes the record and does not authorize its cost or algorithm.</summary>
/// <example><code>
/// static string Algorithm(PhcHash hash) =&gt; hash.Id;
/// </code></example>
public sealed class PhcHash
{
    private PhcHash(string id, long? version, ImmutableDictionary<string, string> parameters, Secret? salt, Secret? hash)
        => (Id, Version, Parameters, Salt, Hash) = (id, version, parameters, salt, hash);
    /// <summary>Algorithm identifier.</summary>
    public string Id { get; }
    /// <summary>Optional unsigned 32-bit version.</summary>
    public long? Version { get; }
    /// <summary>Algorithm parameters keyed by exact name.</summary>
    public ImmutableDictionary<string, string> Parameters { get; }
    /// <summary>Salt bytes encoded in standard padded base64.</summary>
    public Secret? Salt { get; }
    /// <summary>Derived bytes encoded in standard padded base64.</summary>
    public Secret? Hash { get; }
    /// <summary>Describe a PHC record, returning null if its identifier, version or base64 cannot be read.</summary>
    public static PhcHash? Parse(Secret encoded)
    {
        ArgumentNullException.ThrowIfNull(encoded);
        var fields = encoded.Expose().Split('$');
        if (fields.Length < 2 || fields[0].Length != 0 || fields[1].Length == 0) return null;
        int i = 2;
        long? version = null;
        if (i < fields.Length && fields[i].StartsWith("v=", StringComparison.Ordinal))
        {
            var raw = fields[i++].AsSpan(2);
            if (raw.Length is 0 or > 10 || raw.ContainsAnyExceptInRange('0', '9') || !uint.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var number)) return null;
            version = number;
        }
        var parameters = ImmutableDictionary.CreateBuilder<string, string>(StringComparer.Ordinal);
        if (i < fields.Length && fields[i].Contains('=', StringComparison.Ordinal))
        {
            foreach (var pair in fields[i++].Split(','))
            {
                int eq = pair.IndexOf('=', StringComparison.Ordinal);
                if (eq >= 0) parameters[pair[..eq]] = pair[(eq + 1)..];
            }
        }
        try { return new(fields[1], version, parameters.ToImmutable(), Segment(i), Segment(i + 1)); }
        catch (FormatException) { return null; }
        Secret? Segment(int index)
        {
            if (index >= fields.Length || fields[index].Length == 0) return null;
            return new(Convert.ToBase64String(Decode(fields[index])));
        }
    }
    internal static byte[] Decode(string text)
    {
        if (text.AsSpan().ContainsAny(" \n\r\t")) throw new FormatException();
        return Convert.FromBase64String(text + new string('=', (4 - text.Length % 4) % 4));
    }
}
