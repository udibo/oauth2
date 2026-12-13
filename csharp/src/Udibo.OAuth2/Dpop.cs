using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2;

/// <summary>Atomically remembers proof identifiers for the full acceptance window.</summary>
/// <example><code>
/// static Task&lt;bool&gt; FirstUseAsync(IDpopReplayStore store, string key, DateTimeOffset expiry) =&gt;
///     store.SpendAsync(key, expiry);
/// </code></example>
public interface IDpopReplayStore
{
    /// <summary>Returns true only when this worker spent an unclaimed key. Every worker must share committed spends.</summary>
    Task<bool> SpendAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);
}

/// <summary>Bounded replay storage for one process. Use a shared store across instances.
/// At capacity, new proofs fail closed until a record expires.</summary>
/// <example><code>
/// static IDpopReplayStore ForTests(TimeProvider clock) =&gt; new MemoryDpopReplayStore(clock);
/// </code></example>
public sealed class MemoryDpopReplayStore : IDpopReplayStore
{
    private readonly Lock gate = new();
    private readonly HashSet<string> keys = new(StringComparer.Ordinal);
    private readonly PriorityQueue<string, long> expiry = new();
    private readonly TimeProvider clock;
    private readonly int capacity;
    /// <summary>Configures the time source and maximum number of live proof identifiers.</summary>
    public MemoryDpopReplayStore(TimeProvider? clock = null, int maxEntries = 100000)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        this.clock = clock ?? TimeProvider.System;
        capacity = maxEntries;
    }
    /// <inheritdoc/>
    public Task<bool> SpendAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(key);
        lock (gate)
        {
            var now = clock.GetUtcNow().ToUnixTimeMilliseconds();
            cancellationToken.ThrowIfCancellationRequested();
            while (expiry.TryPeek(out var expired, out long deadline) && deadline <= now)
            {
                keys.Remove(expired);
                expiry.Dequeue();
            }
            if (keys.Count >= capacity || !keys.Add(key)) return Task.FromResult(false);
            expiry.Enqueue(key, expiresAt.ToUnixTimeMilliseconds());
            return Task.FromResult(true);
        }
    }
}

/// <summary>Server-provided nonce policy. Share nonce state across workers serving the same origin.</summary>
/// <example><code>
/// static Task&lt;string&gt; ChallengeAsync(IDpopNoncePolicy policy) =&gt; policy.IssueAsync();
/// </code></example>
public interface IDpopNoncePolicy
{
    /// <summary>Issues a fresh nonce for a retry.</summary>
    Task<string> IssueAsync(CancellationToken cancellationToken = default);
    /// <summary>Accepts only a nonce issued by this service and still current.</summary>
    Task<bool> CheckAsync(string nonce, CancellationToken cancellationToken = default);
    /// <summary>Determines which clients need a nonce. Resource servers pass null.</summary>
    Task<bool> RequiredAsync(IClient? client, CancellationToken cancellationToken = default);
}

/// <summary>Request details bound into a DPoP proof. The URL must come from trusted public endpoint configuration.</summary>
/// <example><code>
/// static Task&lt;DpopProof?&gt; VerifyAsync(DpopVerifier verifier, HttpRequestMessage request, DpopTarget target) =&gt;
///     verifier.VerifyAsync(request, target);
/// </code></example>
public sealed class DpopTarget
{
    /// <summary>Uses the HTTP origin and path, excluding the query and fragment.</summary>
    public DpopTarget(HttpMethod method, Uri url)
    {
        ArgumentNullException.ThrowIfNull(method);
        ArgumentNullException.ThrowIfNull(url);
        Method = method;
        Url = url;
        Htu = Normalize(url) ?? throw new ArgumentException("An absolute HTTP(S) URL without credentials is required.", nameof(url));
    }
    /// <summary>Request method.</summary>
    public HttpMethod Method { get; }
    /// <summary>Trusted public target URI.</summary>
    public Uri Url { get; }
    /// <summary>Access credential for protected-resource requests, absent for token requests.</summary>
    public Secret? AccessToken
    {
        get; init
        {
            if (value is not null && value.Expose().Length == 0) throw new ArgumentException("Missing access credential.", nameof(value));
            field = value;
        }
    }
    /// <summary>Expected proof key thumbprint from a sender-constrained access token. When supplied, a proof is required.</summary>
    public TokenConfirmation? Binding { get; init; }
    internal string Htu { get; }
    internal static string? Normalize(Uri url) => url.IsAbsoluteUri && url.Scheme is "http" or "https" && url.UserInfo.Length == 0 ?
        url.GetLeftPart(UriPartial.Path) : null;
    internal string? AccessHash()
    {
        if (AccessToken is null) return null;
        var data = Encoding.UTF8.GetBytes(AccessToken.Expose());
        try { return Base64Url.EncodeToString(SHA256.HashData(data)); }
        finally { CryptographicOperations.ZeroMemory(data); }
    }
}

/// <summary>A P-256 signing key for a single client's DPoP proofs. Keep it for the lifetime of the bound credentials.</summary>
/// <example><code>
/// static TokenConfirmation Bind(DpopKey key) =&gt; new(key.Thumbprint);
/// </code></example>
public sealed class DpopKey : IDisposable
{
    /// <summary>The sole JOSE algorithm supported for DPoP proofs.</summary>
    public const string Algorithm = "ES256";

    private readonly JwsKey signer;
    private readonly TimeProvider clock;
    private DpopKey(JwsKey signer, JsonElement publicJwk, TimeProvider? clock)
    {
        this.signer = signer;
        this.clock = clock ?? TimeProvider.System;
        PublicJwk = publicJwk;
        Thumbprint = Jwk.Thumbprint(publicJwk);
    }
    /// <summary>Public proof key without private key material.</summary>
    public JsonElement PublicJwk { get; }
    /// <summary>RFC 7638 SHA-256 thumbprint.</summary>
    public string Thumbprint { get; }

    internal static JsonElement PublicPoint(string x, string y) => JsonElement.Parse(new JsonObject
    {
        ["kty"] = "EC",
        ["crv"] = "P-256",
        ["x"] = x,
        ["y"] = y
    }.ToJsonString());

    /// <summary>Generates a fresh platform-backed ES256 signing key.</summary>
    public static DpopKey Generate(TimeProvider? clock = null)
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        try
        {
            var point = key.ExportParameters(false).Q;
            var jwk = PublicPoint(Base64Url.EncodeToString(point.X!), Base64Url.EncodeToString(point.Y!));
            return new(JwsKey.OwnP256(key), jwk, clock);
        }
        catch { key.Dispose(); throw; }
    }

    /// <summary>Restores an ES256 key from protected storage to continue using its bound credentials.</summary>
    public static DpopKey ImportPrivate(Secret jwk, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(jwk);
        using var document = JsonDocument.Parse(jwk.Expose(), new JsonDocumentOptions { AllowDuplicateProperties = false });
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("kty", out var kty) || !kty.ValueEquals("EC"u8))
            throw new ArgumentException("Expected a P-256 private JWK.", nameof(jwk));
        var signer = JwsKey.ImportPrivate(jwk);
        try
        {
            return new(signer, PublicPoint(root.GetProperty("x").GetString()!, root.GetProperty("y").GetString()!), clock);
        }
        catch { signer.Dispose(); throw; }
    }

    /// <summary>Signs a new proof with a fresh identifier. Supply the origin's current nonce when challenged.</summary>
    public Secret CreateProof(DpopTarget target, string? nonce = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        var header = new JsonObject { ["alg"] = Algorithm, ["typ"] = "dpop+jwt", ["jwk"] = JsonNode.Parse(PublicJwk.GetRawText()) };
        var payload = new JsonObject
        {
            ["jti"] = Guid.NewGuid().ToString("D"),
            ["htm"] = target.Method.Method,
            ["htu"] = target.Htu,
            ["iat"] = clock.GetUtcNow().ToUnixTimeSeconds()
        };
        if (target.AccessHash() is { } hash) payload["ath"] = hash;
        if (nonce != null) payload["nonce"] = nonce;
        return signer.Sign(JsonElement.Parse(header.ToJsonString()), JsonElement.Parse(payload.ToJsonString()));
    }
    /// <inheritdoc/>
    public void Dispose() => signer.Dispose();
}

/// <summary>Public key and binding from a verified proof.</summary>
/// <example><code>
/// static Task&lt;DpopProof?&gt; VerifyAsync(DpopVerifier verifier, HttpRequestMessage request, DpopTarget target) =&gt;
///     verifier.VerifyAsync(request, target);
/// </code></example>
public sealed class DpopProof
{
    internal DpopProof(JsonElement jwk)
    {
        PublicJwk = jwk;
        Thumbprint = Jwk.Thumbprint(jwk);
    }
    /// <summary>Verified public key.</summary>
    public JsonElement PublicJwk { get; }
    /// <summary>Compare this value with the token's cnf.jkt before accepting the request.</summary>
    public string Thumbprint { get; }
}

/// <summary>Verifies RFC 9449 ES256 proofs and spends each proof identifier only after all checks succeed.</summary>
/// <example><code>
/// static Task&lt;DpopProof?&gt; VerifyAsync(DpopVerifier verifier, HttpRequestMessage request, DpopTarget target) =&gt;
///     verifier.VerifyAsync(request, target);
/// </code></example>
public sealed class DpopVerifier
{
    private readonly IDpopReplayStore replay;
    private readonly IDpopNoncePolicy? nonces;
    private readonly TimeProvider clock;
    private readonly double age;
    private readonly double future;

    /// <summary>Sets the replay store and optional nonce policy. Defaults to a 60-second age and five seconds of future skew.</summary>
    public DpopVerifier(IDpopReplayStore replayStore, TimeProvider? clock = null, IDpopNoncePolicy? noncePolicy = null, TimeSpan? maxAge = null, TimeSpan? maxFuture = null)
    {
        replay = replayStore ?? throw new ArgumentNullException(nameof(replayStore));
        this.clock = clock ?? TimeProvider.System;
        nonces = noncePolicy;
        age = maxAge?.TotalSeconds ?? 60;
        future = maxFuture?.TotalSeconds ?? 5;
        if (age < 0) throw new ArgumentOutOfRangeException(nameof(maxAge));
        if (future < 0) throw new ArgumentOutOfRangeException(nameof(maxFuture));
    }

    private static OAuth2Exception Invalid() => new(ErrorCode.InvalidDPoPProof);
    private static string? Text(JsonElement obj, string key) => obj.TryGetProperty(key, out var field) && field.ValueKind == JsonValueKind.String ? field.GetString() : null;

    private (DpopProof Proof, string Id, string? Nonce, DateTimeOffset Until, double Issued) Validate(string compact, DpopTarget target, DateTimeOffset instant)
    {
        if (compact.Length is 0 or > 8192) throw Invalid();
        int end = compact.IndexOf('.', StringComparison.Ordinal);
        if (end <= 0 || !CryptoProvider.TryDecode(compact[..end], out var bytes)) throw Invalid();
        var header = JsonElement.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
        if (header.ValueKind != JsonValueKind.Object || Text(header, "alg") != DpopKey.Algorithm || Text(header, "typ") != "dpop+jwt" ||
            !header.TryGetProperty("jwk", out var key) || key.ValueKind != JsonValueKind.Object ||
            Text(key, "kty") != "EC" || Text(key, "crv") != "P-256" || Text(key, "x") is not { } x || Text(key, "y") is not { } y ||
            key.EnumerateObject().Any(p => p.Name is "d" or "p" or "q" or "dp" or "dq" or "qi" or "k" or "oth" or "priv")) throw Invalid();
        var publicKey = DpopKey.PublicPoint(x, y);
        using var verifier = JwsKey.ImportPublic(key);
        var payload = verifier.Verify(new Secret(compact), new Snapshot(instant)) ?? throw Invalid();
        var id = Text(payload, "jti");
        if (id is not { Length: > 0 and <= 256 } || Text(payload, "htm") != target.Method.Method ||
            !Uri.TryCreate(Text(payload, "htu"), UriKind.Absolute, out var uri) || DpopTarget.Normalize(uri) != target.Htu ||
            !payload.TryGetProperty("iat", out var issued) || issued.ValueKind != JsonValueKind.Number ||
            !issued.TryGetDouble(out var seconds) || !double.IsFinite(seconds)) throw Invalid();
        CheckTime(seconds, instant);
        if (target.AccessHash() is { } hash && Text(payload, "ath") != hash) throw Invalid();
        var until = DateTimeOffset.FromUnixTimeMilliseconds(checked((long)Math.Ceiling((seconds + age + 60) * 1000)));
        var proof = new DpopProof(publicKey);
        if (target.Binding != null && target.Binding.Jkt != proof.Thumbprint) throw Invalid();
        return (proof, id, Text(payload, "nonce"), until, seconds);
    }

    private sealed class Snapshot(DateTimeOffset instant) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => instant;
    }

    private void CheckTime(double seconds, DateTimeOffset instant)
    {
        double now = instant.ToUnixTimeMilliseconds() / 1000d;
        if (seconds < now - age || seconds > now + future) throw Invalid();
    }

    /// <summary>Returns null for a missing optional proof. A malformed, stale or replayed proof throws an OAuth2Exception.
    /// For a sender-constrained token require a proof and compare its thumbprint to the stored binding.</summary>
    public async Task<DpopProof?> VerifyAsync(HttpRequestMessage request, DpopTarget target, IClient? client = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();
        if (!request.Headers.NonValidated.TryGetValues("DPoP", out var values)) return target.Binding == null ? null : throw Invalid();
        if (values.Count != 1 || request.Method.Method != target.Method.Method) throw Invalid();
        (DpopProof Proof, string Id, string? Nonce, DateTimeOffset Until, double Issued) verified;
        var instant = clock.GetUtcNow();
        try { verified = Validate(values.First(), target, instant); }
        catch (Exception error) when (error is ArgumentException or JsonException or CryptographicException or FormatException or OverflowException or InvalidOperationException)
        {
            throw Invalid();
        }
        if (nonces != null && await nonces.RequiredAsync(client, cancellationToken).ConfigureAwait(false) &&
            (string.IsNullOrEmpty(verified.Nonce) || !await nonces.CheckAsync(verified.Nonce, cancellationToken).ConfigureAwait(false)))
        {
            var challenge = await nonces.IssueAsync(cancellationToken).ConfigureAwait(false);
            if (string.IsNullOrEmpty(challenge) || challenge.Any(c => c is < '!' or > '~' or '"' or '\\')) throw new InvalidOperationException("Invalid DPoP nonce.");
            throw new OAuth2Exception(ErrorCode.UseDPoPNonce, new() { Headers = [new("DPoP-Nonce", challenge)] });
        }
        cancellationToken.ThrowIfCancellationRequested();
        CheckTime(verified.Issued, clock.GetUtcNow());
        if (!await replay.SpendAsync(verified.Proof.Thumbprint + ":" + verified.Id, verified.Until, cancellationToken).ConfigureAwait(false)) throw Invalid();
        cancellationToken.ThrowIfCancellationRequested();
        CheckTime(verified.Issued, clock.GetUtcNow());
        return verified.Proof;
    }
}
