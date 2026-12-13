using System.Buffers.Text;
using System.Collections.Immutable;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
namespace Udibo.OAuth2.Identity;

internal static class WebAuthn
{
    internal static JsonElement Field(this JsonElement source, string name) => source.ValueKind == JsonValueKind.Object && source.TryGetProperty(name, out var value) ? value : default;
    internal static string? Text(this JsonElement source, string name) => source.Field(name) is { ValueKind: JsonValueKind.String } value ? value.GetString() : null;
    internal static string Id(JsonElement value) => value.Text("id") is { Length: > 0 and <= 1366 } id && id.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_') ? id : "";
    private static byte[] Decode(JsonElement value, string name) => value.Text(name) is { Length: > 0 and <= 65536 } s && CryptoProvider.TryDecode(s, out var bytes) ? bytes : throw new FormatException();
    private static bool Truthy(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.False or JsonValueKind.Null or JsonValueKind.Undefined => false,
        JsonValueKind.Number => value.GetDouble() != 0,
        JsonValueKind.String => value.GetString()!.Length > 0,
        _ => true
    };
    private static void CheckUnicode(JsonElement item)
    {
        if (item.ValueKind == JsonValueKind.Object)
            foreach (var property in item.EnumerateObject()) { _ = property.Name; CheckUnicode(property.Value); }
        if (item.ValueKind == JsonValueKind.Array) foreach (var child in item.EnumerateArray()) CheckUnicode(child);
        if (item.ValueKind == JsonValueKind.String) _ = item.GetString();
    }
    private static byte[] Client(JsonElement value, PasskeyChallenge challenge, PasskeyRelyingParty rp, bool create)
    {
        if (Id(value) is not { Length: > 0 } id || id != value.Text("rawId") || value.Text("type") != "public-key") throw new FormatException();
        var bytes = Decode(value.Field("response"), "clientDataJSON");
        var data = JsonElement.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
        CheckUnicode(data);
        if (data.Text("type") != (create ? "webauthn.create" : "webauthn.get") || data.Text("challenge") != challenge.Challenge || data.Text("origin") is not { } origin || !rp.Origins.Contains(origin)) throw new FormatException();
        bool cross = Truthy(data.Field("crossOrigin"));
        if ((cross || Truthy(data.Field("topOrigin"))) && !(cross && data.Text("topOrigin") is { } top && rp.TopOrigins.Contains(top))) throw new FormatException();
        var binding = data.Field("tokenBinding");
        if (Truthy(binding) && binding.Text("status") is not ("present" or "supported") && binding.Text("status") != (create ? "not-supported" : "notSupported")) throw new FormatException();
        return bytes;
    }
    private static AuthenticatorData Parse(byte[] bytes, PasskeyRelyingParty rp, bool required)
    {
        var data = AuthenticatorData.Parse(bytes);
        if (!data.RpIdHash.AsSpan().SequenceEqual(SHA256.HashData(Encoding.UTF8.GetBytes(rp.Id))) ||
            (data.Flags & 1) == 0 || required && (data.Flags & 4) == 0 || (data.Flags & 24) == 16) throw new FormatException();
        return data;
    }
    internal static Passkey Register(JsonElement value, PasskeyChallenge challenge, PasskeyRelyingParty rp, PasskeyServiceOptions options, string name, DateTimeOffset now, out bool verified)
    {
        Client(value, challenge, rp, true);
        var response = value.Field("response");
        var envelope = PasskeyCbor.Map(Decode(response, "attestationObject"), false);
        if (envelope.GetValueOrDefault("fmt") is not string || envelope.GetValueOrDefault("attStmt") is not Dictionary<object, object> || envelope.GetValueOrDefault("authData") is not byte[] bytes) throw new FormatException();
        var data = Parse(bytes, rp, options.RequireUserVerification);
        if (data.Credential is not { } key || key.Id.Length is 0 or > 1023 || Base64Url.EncodeToString(key.Id) != Id(value)) throw new FormatException();
        if (!options.Algorithms.Contains(Validate(key.PublicKey, null, null))) throw new FormatException();
        var transports = response.Field("transports");
        verified = (data.Flags & 4) != 0;
        return new(Id(value), challenge.UserId!, rp.Id, [.. key.PublicKey], now)
        {
            Name = name,
            Aaguid = key.Aaguid,
            SignCount = data.Counter,
            MultiDevice = (data.Flags & 8) != 0,
            BackedUp = (data.Flags & 16) != 0,
            Transports = transports.ValueKind == JsonValueKind.Array ? [.. transports.EnumerateArray().Where(v => v.ValueKind == JsonValueKind.String).Select(v => v.GetString()!).Where(v => v.Length is > 0 and <= 32).Take(8)] : []
        };
    }
    internal static AuthenticatorData AssertCredential(JsonElement value, PasskeyChallenge challenge, PasskeyRelyingParty rp, bool required, Passkey stored)
    {
        var client = Client(value, challenge, rp, false);
        var response = value.Field("response");
        var handle = response.Field("userHandle");
        if (handle.ValueKind != JsonValueKind.Undefined && (handle.ValueKind != JsonValueKind.String || handle.GetString() is { Length: > 0 } text && text != Base64Url.EncodeToString(Encoding.UTF8.GetBytes(stored.UserId)))) throw new FormatException();
        var bytes = Decode(response, "authenticatorData");
        var data = Parse(bytes, rp, required);
        if (stored.MultiDevice != ((data.Flags & 8) != 0)) throw new FormatException();
        Validate(stored.PublicKey.AsSpan(), [.. bytes, .. SHA256.HashData(client)], Decode(response, "signature"));
        return data;
    }
    private static PasskeyAlgorithm Validate(ReadOnlySpan<byte> bytes, byte[]? message, byte[]? signature)
    {
        var map = PasskeyCbor.Map(bytes, true);
        int Number(int key) => map.GetValueOrDefault((Int128)key) is Int128 n && n >= int.MinValue && n <= int.MaxValue ? (int)n : throw new FormatException();
        byte[] Bytes(int key, int? length = null) => map.GetValueOrDefault((Int128)key) is byte[] { Length: > 0 } b && (length == null || b.Length == length) ? b : throw new FormatException();
        var algorithm = (PasskeyAlgorithm)Number(3);
        int kind = Number(1);
        switch (algorithm)
        {
            case PasskeyAlgorithm.EdDSA when kind == 1 && Number(-1) == 6:
                var x = Bytes(-2, 32);
                if (message == null && !Org.BouncyCastle.Math.EC.Rfc8032.Ed25519.ValidatePublicKeyFull(x, 0)) throw new FormatException();
                if (message != null && !CryptoProvider.VerifyEd25519(x, message, signature!)) throw new FormatException();
                break;
            case PasskeyAlgorithm.ES256 when kind == 2 && Number(-1) == 1:
                using (var ec = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = new ECPoint { X = Bytes(-2, 32), Y = Bytes(-3, 32) } }))
                    if (message != null && !ec.VerifyData(message, signature!, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)) throw new FormatException();
                break;
            case PasskeyAlgorithm.RS256 when kind == 3:
                var modulus = Bytes(-1).AsSpan().TrimStart((byte)0);
                var exponent = Bytes(-2).AsSpan().TrimStart((byte)0);
                if (modulus.Length is < 256 or > 1024 || new BigInteger(modulus, true, true).GetBitLength() < 2048 || exponent.Length is 0 or > 8 || exponent[^1] % 2 == 0 || exponent is [1]) throw new FormatException();
                using (var rsa = RSA.Create(new RSAParameters { Modulus = modulus.ToArray(), Exponent = exponent.ToArray() }))
                    if (message != null && !rsa.VerifyData(message, signature!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)) throw new FormatException();
                break;
            case PasskeyAlgorithm.MLDsa44 or PasskeyAlgorithm.MLDsa65 or PasskeyAlgorithm.MLDsa87 when kind == 7 && MLDsa.IsSupported:
                var variant = algorithm switch { PasskeyAlgorithm.MLDsa44 => MLDsaAlgorithm.MLDsa44, PasskeyAlgorithm.MLDsa65 => MLDsaAlgorithm.MLDsa65, _ => MLDsaAlgorithm.MLDsa87 };
                using (var ml = MLDsa.ImportMLDsaPublicKey(variant, Bytes(-1, variant.PublicKeySizeInBytes)))
                    if (message != null && !ml.VerifyData(message, signature!, Array.Empty<byte>())) throw new FormatException();
                break;
            default: throw new FormatException();
        }
        return algorithm;
    }
}
