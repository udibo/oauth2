using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>RFC 7636 proof keys using the S256 method.</summary>
public static class Pkce
{
    /// <summary>Generates a verifier with 256 bits of entropy.</summary>
    public static Secret GenerateVerifier() => new(Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32)));

    /// <summary>Checks the verifier length and unreserved ASCII alphabet.</summary>
    public static bool IsValidVerifier(string? text) =>
        text is { Length: >= 43 and <= 128 } && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    /// <summary>Computes an unpadded base64url SHA-256 challenge.</summary>
    public static string Challenge(Secret verifier)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        if (!IsValidVerifier(verifier.Expose())) throw new ArgumentException("Invalid PKCE verifier.", nameof(verifier));
        Span<byte> bytes = stackalloc byte[128];
        int length = Encoding.ASCII.GetBytes(verifier.Expose(), bytes);
        try { return Base64Url.EncodeToString(SHA256.HashData(bytes[..length])); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>Verifies the exact canonical challenge, refusing malformed verifiers.</summary>
    public static bool Verify(Secret verifier, string challenge)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(challenge);
        return challenge.Length == 43 && IsValidVerifier(verifier.Expose()) &&
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Challenge(verifier)), Encoding.UTF8.GetBytes(challenge));
    }
}
