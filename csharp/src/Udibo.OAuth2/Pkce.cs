using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>RFC 7636 proof keys using the S256 method.</summary>
/// <example><code>
/// static Secret NewVerifier() =&gt; Pkce.GenerateVerifier();
/// </code></example>
public static class Pkce
{
    /// <summary>Minimum verifier length allowed by RFC 7636.</summary>
    public const int MinVerifierLength = 43;
    /// <summary>Maximum verifier length allowed by RFC 7636.</summary>
    public const int MaxVerifierLength = 128;

    /// <summary>Generates a random authorization state for one browser sign-in.</summary>
    public static string GenerateState() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    /// <summary>Generates a verifier with 256 bits of entropy.</summary>
    public static Secret GenerateVerifier() => Secret.RandomToken();

    /// <summary>Checks the verifier length and unreserved ASCII alphabet.</summary>
    public static bool IsValidVerifier(string? text) =>
        text is { Length: >= MinVerifierLength and <= MaxVerifierLength } && text.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    /// <summary>Checks challenge syntax for S256 or plain. An extension method is responsible for its own syntax.
    /// The server must check the method registry separately before accepting the challenge.</summary>
    public static bool IsValidChallenge(string? challenge, string? method = null) =>
        challenge != null && (method is not (null or "S256" or "plain") || IsValidVerifier(challenge));

    /// <summary>Computes an unpadded base64url SHA-256 challenge.</summary>
    public static string Challenge(Secret verifier)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        if (!IsValidVerifier(verifier.Expose())) throw new ArgumentException("Invalid PKCE verifier.", nameof(verifier));
        Span<byte> bytes = stackalloc byte[MaxVerifierLength];
        int length = Encoding.ASCII.GetBytes(verifier.Expose(), bytes);
        try { return Base64Url.EncodeToString(SHA256.HashData(bytes[..length])); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    /// <summary>Verify a challenge with the named built-in method. Only the exact name S256 is supported.</summary>
    public static bool Verify(Secret verifier, string challenge, string method) =>
        method == "S256" && Verify(verifier, challenge);

    /// <summary>Verifies the exact canonical challenge, refusing malformed verifiers.</summary>
    public static bool Verify(Secret verifier, string challenge)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        ArgumentNullException.ThrowIfNull(challenge);
        return challenge.Length == 43 && IsValidVerifier(verifier.Expose()) &&
            CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(Challenge(verifier)), Encoding.UTF8.GetBytes(challenge));
    }
}
