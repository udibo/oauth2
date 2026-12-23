using System.Collections.Frozen;
using System.Globalization;

namespace Udibo.OAuth2;

/// <summary>Bundled ICANN and private rules, loaded only when wildcard support is selected.</summary>
/// <example><code>
/// static bool IsSuffix(string host) =&gt; PublicSuffixList.IsPublicSuffix(host);
/// </code></example>
public static class PublicSuffixList
{
    private sealed record Snapshot(Uri Source, DateOnly Retrieved, string Sha256, FrozenSet<string> Rules);
    private static readonly Lazy<Snapshot> Data = new(Load);

    /// <summary>Upstream address of the bundled list.</summary>
    public static Uri Source => Data.Value.Source;
    /// <summary>Date the upstream file was retrieved.</summary>
    public static DateOnly Retrieved => Data.Value.Retrieved;
    /// <summary>Lowercase SHA-256 digest of the upstream file.</summary>
    public static string Sha256 => Data.Value.Sha256;
    /// <summary>Number of unique ICANN and private rules.</summary>
    public static int RuleCount => Data.Value.Rules.Count;

    private static Snapshot Load()
    {
        using var stream = typeof(PublicSuffixList).Assembly.GetManifestResourceStream("Udibo.OAuth2.public-suffix-list.txt")!;
        using var reader = new StreamReader(stream);
        _ = reader.ReadLine();
        var source = new Uri(reader.ReadLine()!["# ".Length..]);
        var retrieved = DateOnly.ParseExact(reader.ReadLine()!["# Retrieved ".Length..], "yyyy-MM-dd", CultureInfo.InvariantCulture);
        var digest = reader.ReadLine()!["# SHA-256 ".Length..];
        var rules = reader.ReadToEnd().Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Where(line => !line.StartsWith('#')).ToFrozenSet(StringComparer.OrdinalIgnoreCase);
        return new(source, retrieved, digest, rules);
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
        var list = Data.Value.Rules;
        return !list.Contains("!" + domain) && (list.Contains(domain) || list.Contains("*." + domain[(dot + 1)..]));
    }
}
