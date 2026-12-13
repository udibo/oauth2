using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Udibo.OAuth2.Identity;

/// <summary>Verifier for imported records only. Use a native password hasher for all new accounts.</summary>
/// <example><code>
/// static ILegacyPasswordVerifier? Select(Secret hash) =&gt;
///     LegacyPasswordVerifier.Find([LegacyPasswordVerifier.Argon2()], hash);
/// </code></example>
public interface ILegacyPasswordVerifier
{
    /// <summary>Non-sensitive label used to report upgrades.</summary>
    string Id { get; }
    /// <summary>Recognize a record without performing expensive work.</summary>
    bool CanVerify(Secret encoded);
    /// <summary>Verify a nonempty password or throw PasswordNotCheckedException when at capacity.</summary>
    Task<bool> VerifyAsync(Secret password, Secret encoded, CancellationToken cancellationToken = default);
}

/// <summary>Bounded imported password verification. Share each verifier between requests to enforce its concurrency limit.</summary>
/// <example><code>
/// static ILegacyPasswordVerifier? Select(Secret hash) =&gt;
///     LegacyPasswordVerifier.Find([LegacyPasswordVerifier.Argon2()], hash);
/// </code></example>
public sealed partial class LegacyPasswordVerifier : ILegacyPasswordVerifier
{
    private readonly Func<string, Func<Secret, bool>?> prepare;
    private readonly int maxConcurrent;
    private static readonly System.Buffers.SearchValues<char> BcryptAlphabet = System.Buffers.SearchValues.Create("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789");
    private int active;
    internal LegacyPasswordVerifier(string id, int maxConcurrent, Func<string, Func<Secret, bool>?> prepare)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(id);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxConcurrent);
        Id = id;
        this.maxConcurrent = maxConcurrent;
        this.prepare = prepare;
    }
    /// <inheritdoc/>
    public string Id { get; }
    private Func<Secret, bool>? Prepare(Secret encoded)
    {
        ArgumentNullException.ThrowIfNull(encoded);
        var value = encoded.Expose();
        if (value.Length > 2048) return null;
        try { return prepare(value); }
        catch (FormatException) { return null; }
    }
    /// <inheritdoc/>
    public bool CanVerify(Secret encoded) => Prepare(encoded) != null;

    /// <inheritdoc/>
    public Task<bool> VerifyAsync(Secret password, Secret encoded, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(password);
        cancellationToken.ThrowIfCancellationRequested();
        return password.Expose().Length == 0 ? Task.FromResult(false) : CheckHashAsync(password, encoded, cancellationToken);
    }

    internal async Task<bool> CheckHashAsync(Secret password, Secret encoded, CancellationToken cancellationToken)
    {
        var check = Prepare(encoded);
        if (check == null) return false;
        if (Interlocked.Increment(ref active) > maxConcurrent)
        {
            Interlocked.Decrement(ref active);
            throw new PasswordNotCheckedException("The password verifier is at capacity.");
        }
        try
        {
            var result = await Task.Run(() => check(password), cancellationToken).ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            return result;
        }
        catch (ArgumentException) { return false; }
        finally { Interlocked.Decrement(ref active); }
    }

    /// <summary>Read bcrypt 2a, 2b and 2y records with the original 72-byte UTF-8 limit.</summary>
    public static LegacyPasswordVerifier Bcrypt(int maxCost = 15, int maxConcurrent = 4, string id = "bcrypt")
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxCost, 4);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(maxCost, 31);
        return new(id, maxConcurrent, value =>
        {
            if (value.Length != 60 || value[0] != '$' || value[1] != '2' || value[2] is not ('a' or 'b' or 'y') || value[3] != '$' || value[6] != '$'
               || !char.IsAsciiDigit(value[4]) || !char.IsAsciiDigit(value[5])
               || value.AsSpan(7).ContainsAnyExcept(BcryptAlphabet)) return null;
            int cost = (value[4] - '0') * 10 + value[5] - '0';
            if (cost < 4 || cost > maxCost) return null;
            return password =>
            {
                if (!".Oeu".Contains(value[28], StringComparison.Ordinal)) return false;
                var chars = password.Expose().ToCharArray();
                try { return OpenBsdBCrypt.CheckPassword(value, chars); }
                finally { Array.Clear(chars); }
            };
        });
    }

    /// <summary>Read scrypt PHC records. Limit estimated allocation per derivation, parallelism and total simultaneous checks.</summary>
    public static LegacyPasswordVerifier Scrypt(int maxMemoryBytes = 268435456, int maxParallelism = 4, int maxConcurrent = 4, string id = "scrypt")
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxMemoryBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxParallelism);
        return new(id, maxConcurrent, value =>
        {
            if (Strict(value, "ln", "r", "p") is not { } record || record.Name != "scrypt" || record.Version != null) return null;
            var (log, r, p) = record.Cost;
            if (log is < 1 or > 30 || r < 1 || p < 1 || p > maxParallelism || (long)r * p >= 1L << 30) return null;
            var n = 1 << log;
            if (128L * r > maxMemoryBytes / ((long)n + p + 1)) return null;
            return Derive(record.Salt, record.Hash, (bytes, salt, length) => SCrypt.Generate(bytes, salt, n, r, p, length));
        });
    }

    /// <summary>Read Argon2i, Argon2d and Argon2id PHC records, versions 16 and 19. Memory limits are in KiB per check.</summary>
    public static LegacyPasswordVerifier Argon2(int maxMemoryKiB = 262144, int maxIterations = 10, int maxParallelism = 16, int maxConcurrent = 4, string id = "argon2")
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxMemoryKiB);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxIterations);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxParallelism);
        return new(id, maxConcurrent, value =>
        {
            if (Strict(value, "m", "t", "p") is not { } record || record.Version is not (null or 16 or 19) || record.Salt.Length < 8) return null;
            int type = record.Name switch { "argon2d" => 0, "argon2i" => 1, "argon2id" => 2, _ => -1 };
            var (memory, iterations, p) = record.Cost;
            if (type < 0 || memory > maxMemoryKiB || iterations < 1 || iterations > maxIterations || p < 1 || p > maxParallelism || memory < 8L * p) return null;
            return Derive(record.Salt, record.Hash, (bytes, salt, length) =>
            {
                var generator = new Argon2BytesGenerator();
                generator.Init(new Argon2Parameters.Builder(type).WithVersion(record.Version ?? 16).WithMemoryAsKB(memory).WithIterations(iterations).WithParallelism(p).WithSalt(salt).Build());
                var result = new byte[length];
                generator.GenerateBytes(bytes, result);
                return result;
            });
        });
    }

    private static Func<Secret, bool> Derive(byte[] salt, byte[] hash, Func<byte[], byte[], int, byte[]> derive) => password =>
    {
        var bytes = Encoding.UTF8.GetBytes(password.Expose());
        try
        {
            var result = derive(bytes, salt, hash.Length);
            try { return CryptographicOperations.FixedTimeEquals(result, hash); }
            finally { CryptographicOperations.ZeroMemory(result); }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    };
    private static bool DecimalField(string raw, out int result)
    {
        result = 0;
        return raw.Length is > 0 and <= 10 && (raw.Length == 1 || raw[0] != '0') && !raw.AsSpan().ContainsAnyExceptInRange('0', '9') &&
          int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out result);
    }

    private static (string Name, int? Version, (int, int, int) Cost, byte[] Salt, byte[] Hash)? Strict(string value, string a, string b, string c)
    {
        var fields = value.Split('$');
        if (fields.Length is not (5 or 6) || fields[0].Length != 0 || fields[^1].Contains('=', StringComparison.Ordinal) || fields[^2].Contains('=', StringComparison.Ordinal)) return null;
        int? version = null;
        if (fields.Length == 6)
        {
            if (!fields[2].StartsWith("v=", StringComparison.Ordinal) || !DecimalField(fields[2][2..], out int number)) return null;
            version = number;
        }
        var pairs = fields[^3].Split(',');
        if (pairs.Length != 3) return null;
        var parameters = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var pair in pairs)
        {
            int eq = pair.IndexOf('=', StringComparison.Ordinal);
            if (eq < 1 || !DecimalField(pair[(eq + 1)..], out int n) || !parameters.TryAdd(pair[..eq], n)) return null;
        }
        if (!parameters.TryGetValue(a, out var first) || !parameters.TryGetValue(b, out var second) || !parameters.TryGetValue(c, out var third)) return null;
        var salt = PhcHash.Decode(fields[^2]);
        var hash = PhcHash.Decode(fields[^1]);
        if (salt.Length is 0 or > 1024 || hash.Length is < 16 or > 64) return null;
        return (fields[1], version, (first, second, third), salt, hash);
    }
}
