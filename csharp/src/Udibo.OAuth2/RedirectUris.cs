using System.Globalization;

namespace Udibo.OAuth2;

/// <summary>The registration rule violated by a wildcard redirect URI.</summary>
/// <example><code>
/// static bool InvalidSyntax(RedirectUriPatternViolation error) =&gt; error.Rule == RedirectUriPatternRule.Syntax;
/// </code></example>
public enum RedirectUriPatternRule
{
    /// <summary>Malformed URL or host.</summary>
    Syntax,
    /// <summary>Insecure transport.</summary>
    Scheme,
    /// <summary>More than one wildcard.</summary>
    WildcardCount,
    /// <summary>Wildcard outside the leftmost host label.</summary>
    WildcardPlacement,
    /// <summary>No verified registrable parent domain.</summary>
    ParentDomain
}

/// <summary>Reason for refusing a wildcard registration.</summary>
/// <param name="Rule">Failed rule.</param>
/// <param name="Message">How to correct the registration.</param>
/// <example><code>
/// static bool InvalidSyntax(RedirectUriPatternViolation error) =&gt; error.Rule == RedirectUriPatternRule.Syntax;
/// </code></example>
public sealed record RedirectUriPatternViolation(RedirectUriPatternRule Rule, string Message);

/// <summary>Redirect URI matching for a client's registered callbacks.</summary>
/// <example><code>
/// static string AfterLogin(string? next) =&gt; RedirectUris.SafeReturnTo(next, "/notes");
/// </code></example>
public static class RedirectUris
{
    private static readonly Uri ResolutionOrigin = new("https://app.invalid/");

    /// <summary>Maximum return path length in UTF-16 code units unless the caller specifies a different limit.</summary>
    public const int DefaultMaxReturnToLength = 2048;

    /// <summary>Returns a same-origin path, or the trusted application fallback when the path is unsafe or too long.
    /// Never take the fallback from request data.</summary>
    public static string SafeReturnTo(string? path, string fallback = "/", int maxLength = DefaultMaxReturnToLength)
    {
        ArgumentNullException.ThrowIfNull(fallback);
        ArgumentOutOfRangeException.ThrowIfNegative(maxLength);
        if (path == null || path.Length > maxLength || !path.StartsWith('/') || path.StartsWith("//", StringComparison.Ordinal) ||
            path.Any(c => char.IsControl(c) || c == '\\') || !Uri.TryCreate(ResolutionOrigin, path, out var url) ||
            url.Scheme != ResolutionOrigin.Scheme || url.Authority != ResolutionOrigin.Authority || url.AbsolutePath.StartsWith("//", StringComparison.Ordinal))
            return fallback;
        return path;
    }

    /// <summary>Resumes a local authorization request or starts sign-in with an encoded return path.
    /// The endpoint, login path and fallback must be trusted application configuration.</summary>
    public static string LoginContinuation(string? returnTo, Uri? authorizeEndpoint = null,
        string loginPath = "/auth/login", string fallback = "/", int maxLength = DefaultMaxReturnToLength)
    {
        ArgumentException.ThrowIfNullOrEmpty(loginPath);
        var safe = SafeReturnTo(returnTo, fallback, maxLength);
        if (authorizeEndpoint != null && Uri.TryCreate(ResolutionOrigin, authorizeEndpoint, out var endpoint) &&
            Uri.TryCreate(ResolutionOrigin, safe, out var target) && target.AbsolutePath == endpoint.AbsolutePath)
            return safe;
        return loginPath + "?return_to=" + EncodeComponent(safe);
    }

    internal static string EncodeComponent(string value) =>
        Uri.EscapeDataString(value).Replace("%21", "!", StringComparison.Ordinal)
            .Replace("%27", "'", StringComparison.Ordinal).Replace("%28", "(", StringComparison.Ordinal)
            .Replace("%29", ")", StringComparison.Ordinal).Replace("%2A", "*", StringComparison.Ordinal);

    /// <summary>Whether a value contains a wildcard. This does not establish validity.</summary>
    public static bool IsPattern(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return value.Contains('*', StringComparison.Ordinal);
    }

    /// <summary>Returns the first failed registration rule. Wildcards require a public suffix checker.</summary>
    public static RedirectUriPatternViolation? CheckPattern(string pattern, Func<string, bool>? isPublicSuffix = null)
    {
        if (!IsPattern(pattern)) return null;
        if (!Split(pattern, out var scheme, out var authority, out _))
            return new(RedirectUriPatternRule.Syntax, "Use an absolute URL.");
        if (!scheme.Equals("https", StringComparison.OrdinalIgnoreCase))
            return new(RedirectUriPatternRule.Scheme, "Wildcard callbacks require HTTPS.");
        if (pattern.Count(c => c == '*') != 1)
            return new(RedirectUriPatternRule.WildcardCount, "Use exactly one wildcard.");
        string name = authority[(authority.LastIndexOf('@') + 1)..].Split(':')[0];
        if (!name.Split('.')[0].Contains('*', StringComparison.Ordinal))
            return new(RedirectUriPatternRule.WildcardPlacement, "Only the first host label may contain a wildcard.");
        if (!name.Contains('.', StringComparison.Ordinal))
            return new(RedirectUriPatternRule.ParentDomain, "Use a registrable parent domain.");
        if (Parse(pattern, true) is not { } parsed)
            return new(RedirectUriPatternRule.Syntax, "Use valid host labels and a valid port.");
        if (parsed.Parent.Length == 0 || isPublicSuffix == null || isPublicSuffix(parsed.Parent) ||
            isPublicSuffix("udibo-public-suffix-probe." + parsed.Parent))
            return new(RedirectUriPatternRule.ParentDomain, "Configure a public suffix checker and use a registrable parent domain.");
        return null;
    }

    /// <summary>Returns the authorizing registration in exact, loopback, then wildcard order.
    /// Wildcards are disabled unless a suffix checker such as PublicSuffixList.IsPublicSuffix is supplied.</summary>
    public static string? Match(IReadOnlyList<string> registered, string requested, Func<string, bool>? isPublicSuffix = null)
    {
        ArgumentNullException.ThrowIfNull(registered);
        if (IsPattern(requested)) return null;
        foreach (string entry in registered) if (entry == requested) return entry;
        if (Loopback(requested) is { } requestedLoopback)
            foreach (string entry in registered)
                if (!IsPattern(entry) && Loopback(entry) == requestedLoopback) return entry;
        if (isPublicSuffix == null || Parse(requested, false) is not { } target) return null;
        foreach (string entry in registered)
        {
            if (!IsPattern(entry) || CheckPattern(entry, isPublicSuffix) != null || Parse(entry, true) is not { } pattern ||
                target.Parent != pattern.Parent || target.Port != pattern.Port || target.Tail != pattern.Tail) continue;
            int star = pattern.Label.IndexOf('*', StringComparison.Ordinal);
            if (star >= 0 && target.Label.Length >= pattern.Label.Length &&
                target.Label.StartsWith(pattern.Label[..star], StringComparison.Ordinal) &&
                target.Label.EndsWith(pattern.Label[(star + 1)..], StringComparison.Ordinal)) return entry;
        }
        return null;
    }

    private static bool Split(string raw, out string scheme, out string authority, out string rest)
    {
        scheme = authority = rest = "";
        int separator = raw.IndexOf("://", StringComparison.Ordinal);
        if (separator < 1) return false;
        scheme = raw[..separator];
        var after = raw[(separator + 3)..];
        int end = after.AsSpan().IndexOfAny('/', '?', '#');
        authority = end < 0 ? after : after[..end];
        rest = end < 0 ? "" : after[end..];
        return true;
    }

    private static (string Scheme, string Host, string Tail)? Loopback(string raw)
    {
        if (!Split(raw, out var scheme, out var authority, out var rest) || scheme is not ("http" or "https")) return null;
        int offset = authority.StartsWith("[::1]", StringComparison.Ordinal) ? 5 : 0;
        int colon = authority.AsSpan(offset).IndexOf(':');
        if (colon >= 0) colon += offset;
        var host = colon < 0 ? authority : authority[..colon];
        if (host is not ("127.0.0.1" or "[::1]")) return null;
        if (colon >= 0)
        {
            var port = authority.AsSpan(colon + 1);
            if (port.Length is 0 or > 5 || port[0] == '0' || port.ContainsAnyExceptInRange('0', '9') ||
                !ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out _)) return null;
        }
        return (scheme, host, rest);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Globalization", "CA1308", Justification = "The suffix callback receives lowercase ASCII DNS names.")]
    private static (string Label, string Parent, int Port, string Tail)? Parse(string value, bool pattern)
    {
        if (!Split(value, out var scheme, out var host, out var rest) || !scheme.Equals("https", StringComparison.OrdinalIgnoreCase) ||
            value.Any(c => c <= ' ' || c is '\\' or '\u007f') || host.Contains('@', StringComparison.Ordinal)) return null;
        int colon = host.IndexOf(':', StringComparison.Ordinal);
        ushort port = 443;
        if (colon >= 0)
        {
            if (!ushort.TryParse(host.AsSpan(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port)) return null;
            host = host[..colon];
        }
        if (pattern && host.EndsWith('.')) host = host[..^1];
        if (host.Length is 0 or > 253 || host.EndsWith('.')) return null;
        int dot = host.IndexOf('.', StringComparison.Ordinal);
        if (dot <= 0) return null;
        string label = host[..dot];
        string parent = host[(dot + 1)..];
        try
        {
            var idn = new IdnMapping { UseStd3AsciiRules = true };
            if (pattern)
            {
                if (label.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) || label.Length > 63 ||
                    label.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('*' or '-'))) return null;
            }
            else
            {
                label = idn.GetAscii(label);
                if (label.Contains('.', StringComparison.Ordinal)) return null;
            }
            parent = idn.GetAscii(parent);
            string last = parent[(parent.LastIndexOf('.') + 1)..];
            if (last.All(char.IsAsciiDigit) || (last.StartsWith("0x", StringComparison.OrdinalIgnoreCase) && last[2..].All(char.IsAsciiHexDigit))) return null;
            if (parent.EndsWith('.') || parent.Contains("..", StringComparison.Ordinal)) return null;
            foreach (string part in (pattern ? parent : label + "." + parent).Split('.'))
            {
                if (part.StartsWith("xn--", StringComparison.OrdinalIgnoreCase) &&
                    !idn.GetAscii(idn.GetUnicode(part)).Equals(part, StringComparison.OrdinalIgnoreCase)) return null;
            }
            if (rest.Length == 0 || rest[0] != '/') rest = "/" + rest;
            return (label.ToLowerInvariant(), parent.ToLowerInvariant(), port, rest);
        }
        catch (ArgumentException) { return null; }
    }
}
