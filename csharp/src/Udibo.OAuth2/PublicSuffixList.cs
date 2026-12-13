using System.Collections.Frozen;
using System.Globalization;

namespace Udibo.OAuth2;

/// <summary>Bundled ICANN and private rules, loaded only when wildcard support is selected.</summary>
public static class PublicSuffixList
{
    private static readonly Lazy<FrozenSet<string>> Rules = new(Load);

    private static FrozenSet<string> Load()
    {
        using var stream = typeof(PublicSuffixList).Assembly.GetManifestResourceStream("Udibo.OAuth2.public-suffix-list.txt")!;
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Where(line => !line.StartsWith('#')).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Whether the whole name is a public suffix. Invalid names are treated as public suffixes.</summary>
    public static bool IsPublicSuffix(string domain)
    {
        ArgumentNullException.ThrowIfNull(domain);
        try { domain = new IdnMapping { UseStd3AsciiRules = true }.GetAscii(domain); }
        catch (ArgumentException) { return true; }
        if (domain.EndsWith('.')) domain = domain[..^1];
        if (domain.Length == 0 || domain.EndsWith('.')) return true;
        int dot = domain.IndexOf('.', StringComparison.Ordinal);
        if (dot < 0) return true;
        var list = Rules.Value;
        return !list.Contains("!" + domain) && (list.Contains(domain) || list.Contains("*." + domain[(dot + 1)..]));
    }
}
