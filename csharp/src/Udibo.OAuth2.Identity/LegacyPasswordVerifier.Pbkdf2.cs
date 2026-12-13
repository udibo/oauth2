using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Identity;

public sealed partial class LegacyPasswordVerifier
{
    /// <summary>Read Django, PHC and passlib PBKDF2 records. Bound the combined cost of iterations, digest and output length.</summary>
    public static LegacyPasswordVerifier Pbkdf2(int maxConcurrent = 4, string id = "pbkdf2") => new(id, maxConcurrent, ReadPbkdf2);

    private static Func<Secret, bool>? ReadPbkdf2(string value)
    {
        var fields = value.Split('$');
        string digest;
        byte[] salt, hash;
        int rounds;
        if (fields.Length == 4 && fields[0].StartsWith("pbkdf2_", StringComparison.Ordinal))
        {
            digest = fields[0][7..];
            rounds = Iterations(fields[1]);
            salt = Encoding.UTF8.GetBytes(fields[2]);
            hash = PhcHash.Decode(fields[3]);
        }
        else if (fields.Length == 5 && fields[0].Length == 0 && (fields[1] == "pbkdf2" || fields[1].StartsWith("pbkdf2-", StringComparison.Ordinal)) && !fields[2].Contains('=', StringComparison.Ordinal))
        {
            digest = fields[1] == "pbkdf2" ? "sha1" : fields[1][7..];
            if (!DecimalField(fields[2], out rounds) || fields[3].Length == 0 || fields[3].AsSpan().ContainsAny('+', '=') || fields[4].AsSpan().ContainsAny('+', '=')) return null;
            salt = PhcHash.Decode(fields[3].Replace('.', '+'));
            hash = PhcHash.Decode(fields[4].Replace('.', '+'));
        }
        else if (value.StartsWith("$pbkdf2-", StringComparison.Ordinal) && PhcHash.Parse(new(value)) is { Salt: { } s, Hash: { } h } phc)
        {
            digest = phc.Id[7..];
            rounds = Iterations(phc.Parameters.GetValueOrDefault("i") ?? phc.Parameters.GetValueOrDefault("rounds") ?? string.Empty);
            salt = Convert.FromBase64String(s.Expose());
            hash = Convert.FromBase64String(h.Expose());
        }
        else return null;
        if (hash.Length is < 16 or > 64 || salt.Length > 1024 || rounds < 1) return null;
        var (algorithm, size, cost) = digest switch
        {
            "sha1" => (HashAlgorithmName.SHA1, 20, 1),
            "sha256" => (HashAlgorithmName.SHA256, 32, 1),
            "sha512" => (HashAlgorithmName.SHA512, 64, 2),
            _ => default
        };
        if (size == 0 || (long)rounds * cost * ((hash.Length + size - 1) / size) > 2000000) return null;
        return Derive(salt, hash, (bytes, seed, length) => Rfc2898DeriveBytes.Pbkdf2(bytes, seed, rounds, algorithm, length));
    }

    internal static int Iterations(string input)
    {
        string raw = Identifiers.Classify(input).Value;
        if (raw.Length > 2 && raw[0] == '0')
        {
            int radix = raw[1] switch { 'x' or 'X' => 16, 'b' or 'B' => 2, 'o' or 'O' => 8, _ => 0 };
            if (radix != 0)
            {
                int result = 0;
                foreach (char ch in raw.AsSpan(2))
                {
                    var digit = ch switch { >= '0' and <= '9' => ch - '0', >= 'A' and <= 'F' => ch - 'A' + 10, >= 'a' and <= 'f' => ch - 'a' + 10, _ => 16 };
                    if (digit >= radix) return 0;
                    result = result * radix + digit;
                    if (result > 2000000) return 0;
                }
                return result;
            }
        }
        return !raw.Contains('\0', StringComparison.Ordinal) && double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double n)
            && n is >= 1 and <= 2000000 && double.IsInteger(n) ? (int)n : 0;
    }
}
