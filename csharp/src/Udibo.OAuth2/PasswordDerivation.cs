using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>Low-level password derivation for interoperability with stored records.</summary>
/// <example><code>
/// static Secret Derive(Secret password, string uniqueSalt) =&gt;
///     PasswordDerivation.Pbkdf2(password, uniqueSalt, 600000);
/// </code></example>
public static class PasswordDerivation
{
    /// <summary>Derives 32 bytes with PBKDF2-HMAC-SHA-256 and returns lowercase hexadecimal text.
    /// Use the stored iteration count and UTF-8 salt. Validate imported cost parameters before calling.</summary>
    public static Secret Pbkdf2(Secret password, string salt, int iterations)
    {
        ArgumentNullException.ThrowIfNull(password);
        ArgumentNullException.ThrowIfNull(salt);
        Span<byte> derived = stackalloc byte[32];
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(password.Expose().AsSpan(), new UTF8Encoding(false, true).GetBytes(salt), derived,
                iterations, HashAlgorithmName.SHA256);
            return new(Convert.ToHexStringLower(derived));
        }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }
}
