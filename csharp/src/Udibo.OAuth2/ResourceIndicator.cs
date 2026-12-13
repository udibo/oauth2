using System.Net;
using System.Net.Sockets;

namespace Udibo.OAuth2;

/// <summary>Syntax of one RFC 8707 resource indicator. Server policy decides which resources are allowed.</summary>
/// <example><code>
/// static bool ValidResource(string target) =&gt; ResourceIndicator.IsValid(target);
/// </code></example>
public static class ResourceIndicator
{
    /// <summary>Returns the original absolute URI or raises invalid_target. No component is normalized.</summary>
    public static string Parse(string value) =>
        IsValid(value) ? value : throw new OAuth2Exception(ErrorCode.InvalidTarget, new() { Message = "invalid resource" });

    /// <summary>Tests RFC 3986 absolute URI syntax without a fragment.</summary>
    public static bool IsValid(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        int colon = value.IndexOf(':', StringComparison.Ordinal);
        if (colon < 1 || !char.IsAsciiLetter(value[0])) return false;
        foreach (char c in value.AsSpan(1, colon - 1))
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('+' or '-' or '.')) return false;
        var path = value.AsSpan(colon + 1);
        int question = path.IndexOf('?');
        if (question >= 0)
        {
            if (!Component(path[(question + 1)..], ":@/?")) return false;
            path = path[..question];
        }
        if (path.StartsWith("//", StringComparison.Ordinal))
        {
            path = path[2..];
            int slash = path.IndexOf('/');
            if (slash < 0) return Authority(path);
            if (!Authority(path[..slash])) return false;
            path = path[slash..];
        }
        return Component(path, ":@/");
    }

    private static bool Authority(ReadOnlySpan<char> host)
    {
        int at = host.IndexOf('@');
        if (at >= 0)
        {
            if (!Component(host[..at], ":")) return false;
            host = host[(at + 1)..];
        }
        if (host.StartsWith('['))
        {
            int close = host.IndexOf(']');
            if (close < 2 || !Literal(host[1..close])) return false;
            host = host[(close + 1)..];
            if (host.IsEmpty) return true;
            if (host[0] != ':') return false;
        }
        else
        {
            int colon = host.IndexOf(':');
            if (colon < 0) return Component(host, "");
            if (!Component(host[..colon], "")) return false;
            host = host[colon..];
        }
        foreach (char c in host[1..]) if (!char.IsAsciiDigit(c)) return false;
        return true;
    }

    private static bool Literal(ReadOnlySpan<char> text)
    {
        if (text[0] is 'v' or 'V')
        {
            int dot = text.IndexOf('.');
            if (dot < 2 || dot == text.Length - 1 || text.Contains('%')) return false;
            foreach (char c in text[1..dot]) if (!char.IsAsciiHexDigit(c)) return false;
            return Component(text[(dot + 1)..], ":");
        }
        foreach (char c in text)
            if (!char.IsAsciiHexDigit(c) && c is not (':' or '.')) return false;
        return IPAddress.TryParse(text, out var ip) && ip.AddressFamily == AddressFamily.InterNetworkV6;
    }

    private static bool Component(ReadOnlySpan<char> text, string extra)
    {
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (char.IsAsciiLetterOrDigit(c) || "-._~!$&'()*+,;=".Contains(c, StringComparison.Ordinal) || extra.Contains(c, StringComparison.Ordinal)) continue;
            if (c != '%' || i + 2 >= text.Length || !char.IsAsciiHexDigit(text[i + 1]) ||
                !char.IsAsciiHexDigit(text[i + 2])) return false;
            i += 2;
        }
        return true;
    }
}
