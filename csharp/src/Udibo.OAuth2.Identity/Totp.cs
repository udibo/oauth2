using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace Udibo.OAuth2.Identity;

/// <summary>RFC 6238 HMAC algorithms.</summary>
/// <example><code>
/// static Totp ForEnrollment(TimeProvider clock) =&gt; new(clock, TotpAlgorithm.Sha1);
/// </code></example>
public enum TotpAlgorithm
{
    /// <summary>HMAC-SHA-1, the interoperable default.</summary>
    Sha1,
    /// <summary>HMAC-SHA-256.</summary>
    Sha256,
    /// <summary>HMAC-SHA-512.</summary>
    Sha512
}

/// <summary>Time-based one-time passwords. An accepting service must atomically record the matched step
/// and reject every step at or below the recorded value.</summary>
/// <example><code>
/// static Totp ForEnrollment(TimeProvider clock) =&gt; new(clock, TotpAlgorithm.Sha1);
/// </code></example>
public sealed class Totp
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private readonly TimeProvider clock;
    private readonly int digits;
    private readonly int period;
    private readonly TotpAlgorithm algorithm;

    /// <summary>Configure the shared parameters of an authenticator and verifier.</summary>
    public Totp(TimeProvider? clock = null, TotpAlgorithm algorithm = TotpAlgorithm.Sha1, int digits = 6, int periodSeconds = 30)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(digits);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(periodSeconds);
        if (!Enum.IsDefined(algorithm)) throw new ArgumentOutOfRangeException(nameof(algorithm));
        this.clock = clock ?? TimeProvider.System;
        this.digits = digits;
        this.algorithm = algorithm;
        period = periodSeconds;
    }

    /// <summary>Create a 160-bit enrollment key in unpadded base32.</summary>
    public static Secret GenerateSecret() => new(RandomNumberGenerator.GetString(Alphabet, 32));

    private static string Normalize(Secret secret)
    {
        ArgumentNullException.ThrowIfNull(secret);
        var text = new string(secret.Expose().Where(c => c != '=' && !Identifiers.Whitespace.Contains(c, StringComparison.Ordinal)).ToArray()).ToUpperInvariant();
        if (text.Length == 0 || text.Any(c => !Alphabet.Contains(c, StringComparison.Ordinal))) throw new FormatException("Invalid base32 secret.");
        return text;
    }

    /// <summary>Explicitly decode a confidential enrollment key. Clear the returned buffer after use.</summary>
    public static byte[] DecodeSecret(Secret secret)
    {
        var text = Normalize(secret);
        if (text.Length % 8 is 1 or 3 or 6) throw new FormatException("Invalid base32 length.");
        var bytes = new byte[checked(text.Length * 5) / 8];
        int bits = 0, buffer = 0, index = 0;
        foreach (var c in text)
        {
            buffer = (buffer << 5) | Alphabet.IndexOf(c, StringComparison.Ordinal);
            bits += 5;
            if (bits >= 8) bytes[index++] = (byte)(buffer >> (bits -= 8));
        }
        return bytes;
    }

    private static string Escape(string text) => Uri.EscapeDataString(text).Replace("%21", "!", StringComparison.Ordinal)
        .Replace("%27", "'", StringComparison.Ordinal).Replace("%28", "(", StringComparison.Ordinal)
        .Replace("%29", ")", StringComparison.Ordinal).Replace("%2A", "*", StringComparison.Ordinal);

    private long Step() => (long)Math.Floor((double)clock.GetUtcNow().ToUnixTimeSeconds() / period);

    /// <summary>Build a confidential authenticator enrollment URI. Never include it in logs.</summary>
    public Secret BuildEnrollmentUri(Secret secret, string issuer, string accountName)
    {
        var organization = Escape(issuer);
        var label = Escape(accountName);
        return new(FormattableString.Invariant($"otpauth://totp/{organization}:{label}?secret={Normalize(secret)}&issuer={organization}&algorithm={algorithm.ToString().ToUpperInvariant()}&digits={digits}&period={period}"));
    }

    /// <summary>Calculate the current code for a base32 key.</summary>
    public Secret GenerateCode(Secret secret)
    {
        var key = DecodeSecret(secret);
        try { return GenerateCode(key); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Calculate the current code for a binary key without retaining the key.</summary>
    public Secret GenerateCode(ReadOnlySpan<byte> key)
    {
        if (key.IsEmpty) throw new ArgumentException("Empty TOTP key.", nameof(key));
        return Code(key, Step());
    }

    /// <summary>Return the latest matching time step or null. Check the same number of windows on either side of the current step.</summary>
    public long? Verify(Secret secret, Secret code, int windows = 1)
    {
        var key = DecodeSecret(secret);
        try { return VerifyBytes(key, code, windows); }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    /// <summary>Return the latest matching step for a binary enrollment key, or null for a refusal.</summary>
    public long? VerifyBytes(ReadOnlySpan<byte> key, Secret code, int windows = 1)
    {
        if (key.IsEmpty) throw new ArgumentException("Empty TOTP key.", nameof(key));
        ArgumentOutOfRangeException.ThrowIfNegative(windows);
        ArgumentNullException.ThrowIfNull(code);
        var submitted = new string(code.Expose().Where(c => !Identifiers.Whitespace.Contains(c, StringComparison.Ordinal)).ToArray());
        if (submitted.Length != digits || !submitted.All(char.IsAsciiDigit)) return null;
        var step = Step();
        long? match = null;
        for (long i = Math.Max(0, step - windows); i <= step + windows; i++)
            if (Code(key, i).MatchesPresented(submitted)) match = i;
        return match;
    }

    private Secret Code(ReadOnlySpan<byte> key, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> mac = stackalloc byte[64];
#pragma warning disable CA5350 // RFC 6238 requires HMAC-SHA-1 for compatibility with existing authenticators.
        int length = algorithm switch
        {
            TotpAlgorithm.Sha1 => HMACSHA1.HashData(key, counter, mac),
            TotpAlgorithm.Sha256 => HMACSHA256.HashData(key, counter, mac),
            _ => HMACSHA512.HashData(key, counter, mac)
        };
#pragma warning restore CA5350
        var offset = mac[length - 1] & 15;
        var value = BinaryPrimitives.ReadInt32BigEndian(mac[offset..]) & int.MaxValue;
        CryptographicOperations.ZeroMemory(mac);
        var text = value.ToString(CultureInfo.InvariantCulture);
        return new(text.Length > digits ? text[^digits..] : text.PadLeft(digits, '0'));
    }
}
