using System.Buffers.Binary;
using System.Text;

namespace Udibo.OAuth2.Identity;

// WebAuthn uses a different CBOR profile for the attestation envelope and
// the encoded authenticator data. Keep the latter's original signed bytes.
internal ref struct PasskeyCbor(ReadOnlySpan<byte> input, bool minimal)
{
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private ReadOnlySpan<byte> remaining = input;
    internal readonly int Remaining => remaining.Length;

    internal ReadOnlySpan<byte> Take(int length)
    {
        if (remaining.Length < length) throw new FormatException();
        var value = remaining[..length];
        remaining = remaining[length..];
        return value;
    }

    internal object Read(int depth = 0)
    {
        if (depth > 16) throw new FormatException();
        int head = Take(1)[0], type = head >> 5, info = head & 31;
        if (type == 7)
        {
            if (info is >= 20 and <= 23) return (byte)info;
            if (minimal || info is < 25 or > 27) throw new FormatException();
            Take(1 << (info - 24));
            return (byte)info;
        }
        ulong value = info switch
        {
            < 24 => (ulong)info,
            24 => Take(1)[0],
            25 => BinaryPrimitives.ReadUInt16BigEndian(Take(2)),
            26 => BinaryPrimitives.ReadUInt32BigEndian(Take(4)),
            27 => BinaryPrimitives.ReadUInt64BigEndian(Take(8)),
            _ => throw new FormatException()
        };
        if (minimal && (value > 9007199254740991 ||
            info == 24 && value < 24 || info == 25 && value <= byte.MaxValue ||
            info == 26 && value <= ushort.MaxValue || info == 27 && value <= uint.MaxValue))
            throw new FormatException();
        if (type == 0) return (Int128)value;
        if (type == 1) return -1 - (Int128)value;
        if (type is 2 or 3)
        {
            if (value > (ulong)Remaining) throw new FormatException();
            var bytes = Take((int)value);
            if (type == 2) return bytes.ToArray();
            if (minimal && !Ascii.IsValid(bytes)) throw new FormatException();
            try { return Utf8.GetString(bytes); }
            catch (DecoderFallbackException ex) { throw new FormatException("Invalid CBOR text.", ex); }
        }
        if (value > 64 || type == 6) throw new FormatException();
        // Arrays have no fields consumed by this verifier.
        if (type == 4)
        {
            for (int i = 0; i < (int)value; i++) Read(depth + 1);
            return Array.Empty<object>();
        }
        Dictionary<object, object> map = [];
        for (int i = 0; i < (int)value; i++)
        {
            object key = Read(depth + 1);
            if (key is not (string or Int128) || !map.TryAdd(key, Read(depth + 1))) throw new FormatException();
        }
        return map;
    }

    internal static Dictionary<object, object> Map(ReadOnlySpan<byte> bytes, bool minimal)
    {
        var reader = new PasskeyCbor(bytes, minimal);
        if (reader.Read() is not Dictionary<object, object> result || reader.Remaining != 0) throw new FormatException();
        return result;
    }
}

internal sealed record AttestedCredential(Guid Aaguid, byte[] Id, byte[] PublicKey);
internal sealed record AuthenticatorData(byte[] RpIdHash, byte Flags, uint Counter, AttestedCredential? Credential)
{
    internal static AuthenticatorData Parse(ReadOnlySpan<byte> bytes)
    {
        var reader = new PasskeyCbor(bytes, true);
        var hash = reader.Take(32).ToArray();
        byte flags = reader.Take(1)[0];
        uint count = BinaryPrimitives.ReadUInt32BigEndian(reader.Take(4));
        AttestedCredential? credential = null;
        if ((flags & 0x40) != 0)
        {
            var guid = new Guid(reader.Take(16), bigEndian: true);
            var id = reader.Take(BinaryPrimitives.ReadUInt16BigEndian(reader.Take(2))).ToArray();
            int start = bytes.Length - reader.Remaining;
            reader.Read();
            credential = new(guid, id, bytes[start..^reader.Remaining].ToArray());
        }
        if ((flags & 0x80) != 0 && reader.Read() is not Dictionary<object, object> || reader.Remaining != 0)
            throw new FormatException();
        return new(hash, flags, count, credential);
    }
}
