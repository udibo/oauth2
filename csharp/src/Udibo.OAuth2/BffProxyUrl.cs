using System.Globalization;
using System.Text;

namespace Udibo.OAuth2;

// Uri canonicalizes traversal before exposing AbsolutePath. Inspect the exact
// request target first, including the second decoding performed by some routers.
internal static class BffProxyUrl
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    internal static string? Resolve(Uri upstream, string original, string? stripPrefix)
    {
        if (!upstream.IsAbsoluteUri || upstream.Scheme is not ("https" or "http") || upstream.UserInfo.Length > 0 || upstream.Host.Length == 0)
            throw new ArgumentException("Expected an absolute HTTP(S) upstream without user information.", nameof(upstream));
        if (original.Any(c => c < ' ' || c == 127)) return null;
        int scheme = original.IndexOf("://", StringComparison.Ordinal);
        if (scheme <= 0 || !Uri.CheckSchemeName(original[..scheme])) return null;
        var authority = original.AsSpan(scheme + 3);
        int offset = authority.IndexOfAny("/\\?#");
        if (authority.IsEmpty || offset == 0) return null;
        string rest = offset < 0 ? "" : authority[offset..].ToString();
        int hash = rest.IndexOf('#', StringComparison.Ordinal);
        if (hash >= 0) rest = rest[..hash];
        int question = rest.IndexOf('?', StringComparison.Ordinal);
        string query = question < 0 ? "" : Escape(rest[(question + 1)..], " \"#<>'");
        string path = Escape((question < 0 ? rest : rest[..question]).Replace('\\', '/'), " \"#<>?`{}");
        if (path.Length == 0) path = "/";
        foreach (string segment in path.Split('/'))
        {
            if (Decode(segment) is not { } decoded || Unsafe(decoded)) return null;
            if (decoded.Contains('%', StringComparison.Ordinal) && Decode(decoded) is { } twice && Unsafe(twice)) return null;
        }
        if (!string.IsNullOrEmpty(stripPrefix))
        {
            string prefix = stripPrefix.EndsWith('/') ? stripPrefix[..^1] : stripPrefix;
            if (path == prefix) path = "/";
            else if (path.StartsWith(prefix + "/", StringComparison.Ordinal)) path = path[prefix.Length..];
        }
        string root = upstream.GetLeftPart(UriPartial.Path);
        if (root.EndsWith('/')) root = root[..^1];
        var pinned = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(upstream.Query.TrimStart('?')));
        if (pinned.Count > 0)
        {
            var names = pinned.Select(p => p.Key).ToHashSet(StringComparer.Ordinal);
            var inbound = ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(query));
            query = string.Join('&', inbound.Where(p => !names.Contains(p.Key)).Concat(pinned).Select(p => Form(p.Key) + "=" + Form(p.Value)));
        }
        return root + path + (query.Length > 0 ? "?" + query : "");
    }
    private static bool Unsafe(string decoded)
    {
        foreach (var part in decoded.Split('/', '\\'))
        {
            int parameter = part.IndexOf(';', StringComparison.Ordinal);
            if ((parameter < 0 ? part : part[..parameter]) is "." or "..") return true;
        }
        return false;
    }
    private static string? Decode(string value)
    {
        if (!value.Contains('%', StringComparison.Ordinal)) return value;
        byte[] input;
        try { input = Utf8.GetBytes(value); }
        catch (EncoderFallbackException) { return null; }
        var bytes = new byte[input.Length];
        int count = 0;
        for (int i = 0; i < input.Length; i++)
        {
            if (input[i] != (byte)'%') bytes[count++] = input[i];
            else
            {
                if (i + 2 >= input.Length || !byte.TryParse(Encoding.ASCII.GetString(input, i + 1, 2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var b)) return null;
                bytes[count++] = b; i += 2;
            }
        }
        try { return Utf8.GetString(bytes, 0, count); }
        catch (DecoderFallbackException) { return null; }
    }
    private static string Escape(string value, string extra)
    {
        var result = new StringBuilder(value.Length);
        foreach (byte b in Utf8.GetBytes(value))
        {
            if (b is < 32 or > 126 || extra.Contains((char)b, StringComparison.Ordinal)) result.Append('%').Append(b.ToString("X2", CultureInfo.InvariantCulture));
            else result.Append((char)b);
        }
        return result.ToString();
    }
    private static string Form(string value) => Uri.EscapeDataString(value).Replace("%20", "+", StringComparison.Ordinal).Replace("%2A", "*", StringComparison.Ordinal).Replace("~", "%7E", StringComparison.Ordinal);
}
