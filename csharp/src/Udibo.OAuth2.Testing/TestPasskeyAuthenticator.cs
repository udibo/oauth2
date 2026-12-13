using System.Buffers.Binary;
using System.Buffers.Text;
using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Udibo.OAuth2.Identity;

namespace Udibo.OAuth2.Testing;

/// <summary>Capabilities of the software authenticator.</summary>
/// <example><code>
/// static TestPasskeyAuthenticatorOptions Local() =&gt; new() { Origin = "https://app.example" };
/// </code></example>
public sealed record TestPasskeyAuthenticatorOptions
{
    /// <summary>Serialized browser origin.</summary>
    public required string Origin { get; init; }
    /// <summary>Algorithms the device supports.</summary>
    public ImmutableArray<PasskeyAlgorithm> Algorithms { get; init; } = [PasskeyAlgorithm.ES256];
    /// <summary>Report local user verification.</summary>
    public bool UserVerified { get; init; } = true;
    /// <summary>Report a backed-up multi-device credential.</summary>
    public bool Synced { get; init; } = true;
    /// <summary>Advance a signature counter from one.</summary>
    public bool CountSignatures { get; init; }
}

/// <summary>Per-response browser settings for tests.</summary>
/// <example><code>
/// static bool IsCrossOrigin(TestPasskeyResponseOptions options) =&gt; options.CrossOrigin == true;
/// </code></example>
public record TestPasskeyResponseOptions
{
    /// <summary>Override the reported origin.</summary>
    public string? Origin { get; init; }
    /// <summary>Include a top-level origin.</summary>
    public string? TopOrigin { get; init; }
    /// <summary>Set the cross-origin flag.</summary>
    public bool? CrossOrigin { get; init; }
}

/// <summary>Optional overrides for a registration response.</summary>
/// <example><code>
/// static TestPasskeyRegisterOptions Registration() =&gt; new() { Format = "none" };
/// </code></example>
public sealed record TestPasskeyRegisterOptions : TestPasskeyResponseOptions
{
    /// <summary>Force a specific key algorithm.</summary>
    public PasskeyAlgorithm? Algorithm { get; init; }
    /// <summary>Override the declared COSE algorithm number.</summary>
    public int? CoseAlgorithm { get; init; }
    /// <summary>Format reported in the attestation object.</summary>
    public string Format { get; init; } = "none";
    /// <summary>Optional CBOR-encoded statement map. Empty uses an empty map.</summary>
    public ImmutableArray<byte> Statement { get; init; } = [];
}

/// <summary>Optional overrides for an assertion.</summary>
/// <example><code>
/// static TestPasskeyAuthenticateOptions Unverified() =&gt; new() { UserVerified = false };
/// </code></example>
public sealed record TestPasskeyAuthenticateOptions : TestPasskeyResponseOptions
{
    /// <summary>Select a stored credential explicitly.</summary>
    public string? CredentialId { get; init; }
    /// <summary>Override the reported user verification flag.</summary>
    public bool? UserVerified { get; init; }
    /// <summary>Override the reported backup flags.</summary>
    public bool? Synced { get; init; }
    /// <summary>Override the reported counter.</summary>
    public uint? SignCount { get; init; }
}

/// <summary>Public description of a test credential.</summary>
/// <param name="CredentialId">Base64url identifier.</param>
/// <param name="RpId">Relying party.</param>
/// <param name="UserHandle">Base64url subject.</param>
/// <param name="SignCount">Current counter.</param>
/// <param name="Algorithm">Actual algorithm.</param>
/// <example><code>
/// static bool BelongsTo(TestPasskeyCredential key, string rpId) =&gt; key.RpId == rpId;
/// </code></example>
public sealed record TestPasskeyCredential(string CredentialId, string RpId, string UserHandle, uint SignCount, PasskeyAlgorithm Algorithm);

/// <summary>In-process test authenticator. Dispose to release signing keys.</summary>
/// <example><code>
/// static TestPasskeyAuthenticator NewDevice() =&gt;
///     new(new() { Origin = "https://app.example" });
/// </code></example>
public sealed class TestPasskeyAuthenticator : IDisposable
{
    private readonly Lock gate = new();
    private readonly TestPasskeyAuthenticatorOptions settings;
    private readonly List<(TestPasskeyCredential Info, IDisposable Key)> credentials = [];
    private bool disposed;
    /// <summary>Create an empty test device.</summary>
    public TestPasskeyAuthenticator(TestPasskeyAuthenticatorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentException.ThrowIfNullOrEmpty(options.Origin);
        if (options.Algorithms.IsDefaultOrEmpty || options.Algorithms.Any(a => !Enum.IsDefined(a))) throw new ArgumentException("Unsupported test algorithms.", nameof(options));
        if (!MLDsa.IsSupported && options.Algorithms.Any(a => a is PasskeyAlgorithm.MLDsa44 or PasskeyAlgorithm.MLDsa65 or PasskeyAlgorithm.MLDsa87)) throw new PlatformNotSupportedException();
        settings = options;
    }
    /// <summary>Snapshot of the public credential metadata.</summary>
    public ImmutableArray<TestPasskeyCredential> Credentials { get { lock (gate) { ObjectDisposedException.ThrowIf(disposed, this); return [.. credentials.Select(c => c.Info)]; } } }
    /// <inheritdoc/>
    public void Dispose()
    {
        lock (gate)
        {
            foreach (var item in credentials) item.Key.Dispose();
            credentials.Clear(); disposed = true;
        }
    }
    private static string Read(JsonNode? value, string field) => value?[field]?.GetValue<string>() ?? throw new ArgumentException("Missing " + field, nameof(value));
    private static byte[] Head(int kind, int value)
    {
        byte b = (byte)(kind << 5);
        return value switch
        {
            < 24 => [(byte)(b + value)],
            <= 255 => [(byte)(b + 24), (byte)value],
            <= 65535 => [(byte)(b + 25), (byte)(value >> 8), (byte)value],
            _ => [(byte)(b + 26), (byte)(value >> 24), (byte)(value >> 16), (byte)(value >> 8), (byte)value]
        };
    }
    private static byte[] Bytes(byte[] data) => [.. Head(2, data.Length), .. data];
    private static byte[] Text(string text) => [.. Head(3, Encoding.UTF8.GetByteCount(text)), .. Encoding.UTF8.GetBytes(text)];
    private static byte[] Header(string rp, bool verified, bool synced, uint count, bool create)
    {
        byte[] data = new byte[37];
        SHA256.HashData(Encoding.UTF8.GetBytes(rp), data.AsSpan(0, 32));
        data[32] = (byte)(1 | (verified ? 4 : 0) | (synced ? 24 : 0) | (create ? 64 : 0));
        BinaryPrimitives.WriteUInt32BigEndian(data.AsSpan(33), count);
        return data;
    }
    private byte[] ClientData(JsonObject options, TestPasskeyResponseOptions overrides, bool create)
    {
        var data = new JsonObject { ["type"] = create ? "webauthn.create" : "webauthn.get", ["challenge"] = Read(options, "challenge"), ["origin"] = overrides.Origin ?? settings.Origin, ["crossOrigin"] = overrides.CrossOrigin ?? (overrides.TopOrigin != null) };
        if (overrides.TopOrigin != null) data["topOrigin"] = overrides.TopOrigin;
        return Encoding.UTF8.GetBytes(data.ToJsonString());
    }
    private static JsonElement Response(string id, byte[] client, JsonObject response)
    {
        response["clientDataJSON"] = Base64Url.EncodeToString(client);
        var result = new JsonObject { ["id"] = id, ["rawId"] = id, ["type"] = "public-key", ["clientExtensionResults"] = new JsonObject(), ["authenticatorAttachment"] = "platform", ["response"] = response };
        return JsonElement.Parse(result.ToJsonString());
    }
    private sealed class EdKey : IDisposable
    {
        private readonly byte[] seed = RandomNumberGenerator.GetBytes(32);
        internal byte[] PublicKey()
        {
            var result = new byte[32];
            Ed25519.GeneratePublicKey(seed, 0, result, 0);
            return result;
        }
        internal byte[] Sign(byte[] message)
        {
            var result = new byte[64];
            Ed25519.Sign(seed, 0, message, 0, message.Length, result, 0);
            return result;
        }
        public void Dispose() => CryptographicOperations.ZeroMemory(seed);
    }
    private static IDisposable Generate(PasskeyAlgorithm algorithm) => algorithm switch
    {
        PasskeyAlgorithm.ES256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
        PasskeyAlgorithm.EdDSA => new EdKey(),
        PasskeyAlgorithm.RS256 => RSA.Create(2048),
        PasskeyAlgorithm.MLDsa44 => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44),
        PasskeyAlgorithm.MLDsa65 => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65),
        PasskeyAlgorithm.MLDsa87 => MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87),
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm))
    };
    private static byte[] Encode(IDisposable key, int alg)
    {
        byte[] id = alg < 0 ? Head(1, ~alg) : Head(0, alg);
        switch (key)
        {
            case ECDsa ec:
                var q = ec.ExportParameters(false).Q;
                return [0xa5, 1, 2, 3, .. id, 0x20, 1, 0x21, .. Bytes(q.X!), 0x22, .. Bytes(q.Y!)];
            case EdKey ed: return [0xa4, 1, 1, 3, .. id, 0x20, 6, 0x21, .. Bytes(ed.PublicKey())];
            case RSA rsa:
                var p = rsa.ExportParameters(false);
                return [0xa4, 1, 3, 3, .. id, 0x20, .. Bytes(p.Modulus!), 0x21, .. Bytes(p.Exponent!)];
            default: return [0xa3, 1, 7, 3, .. id, 0x20, .. Bytes(((MLDsa)key).ExportMLDsaPublicKey())];
        }
    }
    private PasskeyAlgorithm Choose(JsonObject options)
    {
        foreach (var entry in options["pubKeyCredParams"]?.AsArray() ?? throw new ArgumentException("Missing parameters.", nameof(options)))
            if (entry?["alg"]?.GetValue<int>() is int id && settings.Algorithms.Contains((PasskeyAlgorithm)id)) return (PasskeyAlgorithm)id;
        throw new InvalidOperationException("No compatible test algorithm.");
    }
    /// <summary>Create a new credential and a registration response for browser options.</summary>
    public Task<JsonElement> RegisterAsync(JsonObject options, TestPasskeyRegisterOptions? overrides = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();
        overrides ??= new();
        string rp = Read(options["rp"], "id"), handle = Read(options["user"], "id");
        ArgumentException.ThrowIfNullOrEmpty(rp);
        var algorithm = overrides.Algorithm ?? Choose(options);
        var id = RandomNumberGenerator.GetBytes(16);
        var info = new TestPasskeyCredential(Base64Url.EncodeToString(id), rp, handle, settings.CountSignatures ? 1u : 0u, algorithm);
        var client = ClientData(options, overrides, true);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            IDisposable? key = Generate(algorithm);
            try
            {
                byte[] auth = [.. Header(rp, settings.UserVerified, settings.Synced, info.SignCount, true), .. new byte[16], 0, 16, .. id, .. Encode(key, overrides.CoseAlgorithm ?? (int)algorithm)];
                byte[] statement = overrides.Statement.IsDefaultOrEmpty ? [0xa0] : [.. overrides.Statement];
                byte[] envelope = [0xa3, .. Text("fmt"), .. Text(overrides.Format), .. Text("attStmt"), .. statement, .. Text("authData"), .. Bytes(auth)];
                var response = Response(info.CredentialId, client, new() { ["attestationObject"] = Base64Url.EncodeToString(envelope), ["transports"] = new JsonArray("internal", "hybrid") });
                credentials.Add((info, key)); key = null;
                return Task.FromResult(response);
            }
            finally { key?.Dispose(); }
        }
    }
    /// <summary>Sign an assertion with a stored test credential.</summary>
    public Task<JsonElement> AuthenticateAsync(JsonObject options, TestPasskeyAuthenticateOptions? overrides = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        cancellationToken.ThrowIfCancellationRequested();
        overrides ??= new();
        string rp = Read(options, "rpId");
        var allowed = options["allowCredentials"]?.AsArray().Select(x => Read(x, "id")).ToHashSet(StringComparer.Ordinal);
        var client = ClientData(options, overrides, false);
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            cancellationToken.ThrowIfCancellationRequested();
            int index = credentials.FindIndex(c => c.Info.RpId == rp && (overrides.CredentialId != null ? overrides.CredentialId == c.Info.CredentialId : allowed is not { Count: > 0 } || allowed.Contains(c.Info.CredentialId)));
            if (index < 0) throw new InvalidOperationException("No matching test credential.");
            var (info, key) = credentials[index];
            if (settings.CountSignatures) info = info with { SignCount = checked(info.SignCount + 1) };
            byte[] auth = Header(rp, overrides.UserVerified ?? settings.UserVerified, overrides.Synced ?? settings.Synced, overrides.SignCount ?? info.SignCount, false);
            byte[] message = [.. auth, .. SHA256.HashData(client)];
            byte[] signature = key switch
            {
                ECDsa ec => ec.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence),
                RSA rsa => rsa.SignData(message, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                EdKey ed => ed.Sign(message),
                _ => ((MLDsa)key).SignData(message, [])
            };
            credentials[index] = (info, key);
            return Task.FromResult(Response(info.CredentialId, client, new() { ["authenticatorData"] = Base64Url.EncodeToString(auth), ["signature"] = Base64Url.EncodeToString(signature), ["userHandle"] = info.UserHandle }));
        }
    }
}
