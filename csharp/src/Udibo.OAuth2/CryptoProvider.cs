using System.Security.Cryptography;
using Org.BouncyCastle.Math.EC.Rfc8032;
using System.Buffers.Text;

namespace Udibo.OAuth2;

internal static class CryptoProvider
{
    // Require a unique, unpadded spelling independent of runtime decoder behavior.
    internal static bool TryDecode(string text, out byte[] bytes)
    {
        try
        {
            bytes = Base64Url.DecodeFromChars(text);
            return string.Equals(Base64Url.EncodeToString(bytes), text, StringComparison.Ordinal);
        }
        catch (FormatException)
        {
            bytes = [];
            return false;
        }
    }

    internal static byte[] MacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message)
    {
        if (key.IsEmpty) throw new ArgumentException("An HMAC key cannot be empty.", nameof(key));
        return HMACSHA256.HashData(key, message);
    }

    // WebAuthn EdDSA keys only. This does not extend the JWT algorithm allow-list.
    internal static bool VerifyEd25519(byte[] publicKey, byte[] message, byte[] signature) =>
        publicKey.Length == Ed25519.PublicKeySize && signature.Length == Ed25519.SignatureSize &&
        Ed25519.ValidatePublicKeyFull(publicKey, 0) &&
        Ed25519.Verify(signature, 0, publicKey, 0, message, 0, message.Length);
}
