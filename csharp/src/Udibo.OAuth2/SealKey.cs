using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2;

/// <summary>A purpose-specific AES-256-GCM key. Dispose it after the last operation.</summary>
/// <example><code>
/// static SealKey Derive(Secret key) =&gt; SealKey.Derive(key, "notes-session");
/// </code></example>
public sealed class SealKey : IDisposable
{
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private readonly Lock gate = new();
    private readonly AesGcm cipher;

    private SealKey(ReadOnlySpan<byte> key) => cipher = new AesGcm(key, TagSize);

    /// <summary>Derives a key using HKDF-SHA-256. Use a distinct info label for each purpose.</summary>
    public static SealKey Derive(Secret secret, string info)
    {
        ArgumentNullException.ThrowIfNull(secret);
        ArgumentNullException.ThrowIfNull(info);
        if (secret.Expose().Length == 0) throw new ArgumentException("A seal secret cannot be empty.", nameof(secret));
        var material = Encoding.UTF8.GetBytes(secret.Expose());
        try { return Derive(material, info); }
        finally { CryptographicOperations.ZeroMemory(material); }
    }

    /// <summary>Derives a purpose-specific key from binary secret material with HKDF-SHA-256.</summary>
    public static SealKey Derive(ReadOnlySpan<byte> material, string info)
    {
        ArgumentNullException.ThrowIfNull(info);
        if (material.IsEmpty) throw new ArgumentException("A seal secret cannot be empty.", nameof(material));
        Span<byte> key = stackalloc byte[32];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, material, key, ReadOnlySpan<byte>.Empty, new UTF8Encoding(false, true).GetBytes(info));
            return new(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>Encrypts bytes with a fresh 96-bit nonce and returns the authenticated envelope.</summary>
    public Secret Seal(ReadOnlySpan<byte> plaintext)
    {
        var data = new byte[checked(NonceSize + plaintext.Length + TagSize)];
        var nonce = data.AsSpan(0, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        lock (gate)
            cipher.Encrypt(nonce, plaintext, data.AsSpan(NonceSize, plaintext.Length), data.AsSpan(^TagSize));
        return new(Base64Url.EncodeToString(data));
    }

    /// <summary>Opens a sealed value. Malformed values and authentication failures return null.</summary>
    public byte[]? Unseal(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        if (!CryptoProvider.TryDecode(text, out var bytes) || bytes.Length < NonceSize + TagSize) return null;
        var plaintext = new byte[bytes.Length - NonceSize - TagSize];
        try
        {
            lock (gate)
                cipher.Decrypt(bytes.AsSpan(0, NonceSize), bytes.AsSpan(NonceSize, plaintext.Length), bytes.AsSpan(^TagSize), plaintext);
            return plaintext;
        }
        catch (AuthenticationTagMismatchException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return null;
        }
    }

    /// <summary>Releases the native cipher and its key.</summary>
    public void Dispose()
    {
        lock (gate) cipher.Dispose();
    }
}
