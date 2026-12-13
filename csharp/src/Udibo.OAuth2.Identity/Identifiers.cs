using System.Text;

namespace Udibo.OAuth2.Identity;

/// <summary>The lookup selected for a sign-in identifier.</summary>
public enum IdentifierKind
{
    /// <summary>An account name.</summary>
    Username,
    /// <summary>An identifier containing an at sign.</summary>
    Email,
    /// <summary>A telephone number with at least seven ASCII digits.</summary>
    Phone
}

/// <summary>Sign-in identifier classification and email lookup keys.</summary>
public static class Identifiers
{
    private static readonly UTF8Encoding Strict = new(false, true);
    internal const string Whitespace = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff";

    /// <summary>Returns the lookup kind and trimmed value, preserving inner whitespace and case.</summary>
    public static (IdentifierKind Kind, string Value) Classify(string identifier)
    {
        ArgumentNullException.ThrowIfNull(identifier);
        _ = Strict.GetByteCount(identifier);
        string value = identifier.AsSpan().Trim(Whitespace).ToString();
        if (value.Contains('@', StringComparison.Ordinal)) return (IdentifierKind.Email, value);
        int digits = 0;
        foreach (char c in value.AsSpan(value.StartsWith('+') ? 1 : 0))
        {
            if (char.IsAsciiDigit(c)) digits++;
            else if (c is not ('-' or '(' or ')' or '.') && !Whitespace.Contains(c, StringComparison.Ordinal))
                return (IdentifierKind.Username, value);
        }
        return (digits >= 7 ? IdentifierKind.Phone : IdentifierKind.Username, value);
    }

    /// <summary>Trims and applies Unicode default full lowercasing without normalization or locale tailoring.</summary>
    public static string FoldEmail(string email)
    {
        ArgumentNullException.ThrowIfNull(email);
        _ = Strict.GetByteCount(email);
        var runes = email.AsSpan().Trim(Whitespace).ToString().EnumerateRunes().ToArray();
        var result = new StringBuilder(email.Length);
        for (int i = 0; i < runes.Length; i++)
        {
            int scalar = runes[i].Value;
            if (scalar == 0x130) result.Append("i\u0307");
            else if (scalar == 0x3a3 && AdjacentCased(i, -1) && !AdjacentCased(i, 1)) result.Append('\u03c2');
            else
            {
                int index = UnicodeData.Upper.BinarySearch(scalar);
                result.Append(index < 0 ? runes[i] : new Rune(UnicodeData.Lower[index]));
            }
        }
        return result.ToString();

        bool AdjacentCased(int index, int step)
        {
            for (int j = index + step; (uint)j < (uint)runes.Length; j += step)
                if (!InRange(UnicodeData.Ignored, runes[j].Value)) return InRange(UnicodeData.Cased, runes[j].Value);
            return false;
        }
    }

    private static bool InRange(ReadOnlySpan<int> boundaries, int scalar)
    {
        int index = boundaries.BinarySearch(scalar);
        return ((index < 0 ? ~index : index + 1) & 1) != 0;
    }
}
