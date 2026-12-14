using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;

namespace Udibo.OAuth2.Identity;

/// <summary>One set of recovery codes. Show the codes once and persist only their hashes.</summary>
/// <example><code>
/// static RecoveryCodes NewSet() =&gt; RecoveryCodes.Generate();
/// </code></example>
public sealed class RecoveryCodes
{
    /// <summary>Canonical code length without the separator.</summary>
    public const int Length = 16;
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    private RecoveryCodes(ImmutableArray<Secret> codes)
    {
        Codes = codes;
        Hashes = [.. codes.Select(Hash)];
    }
    /// <summary>Single-use codes for the account holder.</summary>
    public ImmutableArray<Secret> Codes { get; }
    /// <summary>SHA-256 hashes in the same order as the codes.</summary>
    public ImmutableArray<string> Hashes { get; }

    /// <summary>Generate independent 80-bit recovery codes.</summary>
    public static RecoveryCodes Generate(int count = IdentityDefaults.RecoveryCodeCount)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(count);
        var codes = ImmutableArray.CreateBuilder<Secret>(count);
        for (int i = 0; i < count; i++) codes.Add(new(RandomNumberGenerator.GetString(Alphabet, Length).Insert(8, "-")));
        return new(codes.MoveToImmutable());
    }

    /// <summary>Uppercase and retain ASCII letters and digits.</summary>
    public static Secret Normalize(Secret code)
    {
        ArgumentNullException.ThrowIfNull(code);
        return new(new string(code.Expose().ToUpperInvariant().Where(char.IsAsciiLetterOrDigit).ToArray()));
    }

    /// <summary>Hash the canonical form to lowercase hex for storage.</summary>
    public static string Hash(Secret code) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Normalize(code).Expose())));

    /// <summary>Return the matching hash index or null. Atomically consume the hash before accepting the credential.</summary>
    public static int? Verify(Secret code, IReadOnlyList<string> hashes)
    {
        ArgumentNullException.ThrowIfNull(hashes);
        var canonical = Normalize(code);
        if (canonical.Expose().Length != Length) return null;
        var hash = new Secret(Hash(canonical));
        int? match = null;
        for (int i = 0; i < hashes.Count; i++)
            if (hash.MatchesPresented(hashes[i])) match = i;
        return match;
    }
}
