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
}
