using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace Udibo.OAuth2.Identity;

internal sealed class Argon2idPasswordHasher : IPasswordHasher
{
    private static readonly SemaphoreSlim Slots = new(2);
    private const string Settings = "v=19,m=32768,p=1";
    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdef");

    private static Secret Derive(Secret password, string salt, int memory)
    {
        var key = Encoding.UTF8.GetBytes(password.Expose());
        var digest = new byte[32];
        try
        {
            var generator = new Argon2BytesGenerator();
            generator.Init(new Argon2Parameters.Builder(2).WithVersion(19).WithMemoryAsKB(memory)
                .WithIterations(2).WithParallelism(1).WithSalt(Convert.FromHexString(salt)).Build());
            generator.GenerateBytes(key, digest);
            return new Secret(Convert.ToHexStringLower(digest));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    internal static async Task<Secret> DeriveAsync(Secret password, string salt, int memory, CancellationToken ct)
    {
        await Slots.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var result = await Task.Run(() => Derive(password, salt, memory), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            return result;
        }
        finally { Slots.Release(); }
    }

    public async Task<PasswordCredential> HashAsync(Secret password, CancellationToken cancellationToken = default)
    {
        if (password.Expose().Length == 0) throw new IdentityException(IdentityErrorCode.WeakPassword);
        var salt = PasswordIdentityService.GenerateSalt();
        return new()
        {
            Salt = salt,
            Hash = await DeriveAsync(password, salt, 32768, cancellationToken).ConfigureAwait(false),
            Parameters = new("argon2id", 2) { Settings = Settings }
        };
    }

    public async Task<bool> VerifyAsync(Secret password, PasswordCredential credential, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (password.Expose().Length == 0) return false;
        int memory = Profile(credential);
        if (memory == 0)
        {
            _ = await HashAsync(password, cancellationToken).ConfigureAwait(false);
            return false;
        }
        var computed = await DeriveAsync(password, credential.Salt, memory, cancellationToken).ConfigureAwait(false);
        return computed.Matches(credential.Hash);
    }

    internal static int Profile(PasswordCredential credential)
    {
        if (credential.Parameters is not { Algorithm: "argon2id", Iterations: 2 } ||
            credential.Salt is not { Length: 32 } || credential.Salt.AsSpan().ContainsAnyExcept(HexDigits) ||
            credential.Hash?.Expose() is not { Length: 64 } hash || hash.AsSpan().ContainsAnyExcept(HexDigits))
            return 0;
        return credential.Parameters.Settings switch
        {
            Settings => 32768,
            "v=19,m=19456,p=1" => 19456,
            "v=19,m=65536,p=1" => 65536,
            _ => 0
        };
    }

    public bool NeedsRehash(PasswordCredential credential) => credential.Parameters?.Settings == "v=19,m=19456,p=1";
}

internal sealed class MixedPasswordHasher(bool writeArgon2id, bool migrateFromArgon2id, int iterations) : IPasswordHasher
{
    private readonly PasswordIdentityService pb = new(iterations);
    internal Func<Secret, string, int, CancellationToken, Task<Secret>> Pbkdf2 { get; init; } = PasswordIdentityService.DeriveAsync;
    internal Func<Secret, string, int, CancellationToken, Task<Secret>> Argon2id { get; init; } = Argon2idPasswordHasher.DeriveAsync;

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private static bool ReadableSalt(string salt)
    {
        try { _ = StrictUtf8.GetByteCount(salt); }
        catch (EncoderFallbackException) { return false; }
        return true;
    }

    // HashAsync is also the unknown-account path. Derive all profiles in
    // the same order and only trust a comparison from the requested profile.
    private async Task<(PasswordCredential Created, bool Match)> WorkAsync(Secret password, PasswordCredential? row, CancellationToken ct)
    {
        var p = row?.Parameters;
        int n = p?.Iterations ?? PasswordIdentityService.LegacyIterations;
        bool usePb = row is { Salt: not null, Hash: not null } && ReadableSalt(row.Salt) &&
            p is null or { Algorithm: PasswordIdentityService.Algorithm, Settings: null } && n > 0 && n <= pb.Iterations;
        if (!usePb) n = pb.Iterations;
        int profile = row is null ? 0 : Argon2idPasswordHasher.Profile(row);
        var salt = PasswordIdentityService.GenerateSalt();
        var expected = row?.Hash ?? new Secret(new string('0', 64));
        var digest = await Pbkdf2(password, usePb ? row?.Salt ?? salt : salt, n, ct).ConfigureAwait(false);
        _ = await Pbkdf2(password, salt, pb.Iterations - n + 1, ct).ConfigureAwait(false);
        bool match = digest.Matches(expected) && usePb;
        var parameters = new PasswordHashParams(PasswordIdentityService.Algorithm, pb.Iterations);
        foreach (int memory in new[] { 19456, 32768, 65536 })
        {
            var value = await Argon2id(password, profile == 0 ? salt : row?.Salt ?? salt, memory, ct).ConfigureAwait(false);
            if (value.Matches(expected) && memory == profile) match = true;
            if (writeArgon2id && memory == 32768)
            {
                digest = value;
                parameters = new("argon2id", 2) { Settings = "v=19,m=32768,p=1" };
            }
        }
        return (new PasswordCredential { Salt = salt, Hash = digest, Parameters = parameters }, match);
    }

    public async Task<PasswordCredential> HashAsync(Secret password, CancellationToken cancellationToken = default)
    {
        if (password.Expose().Length == 0) throw new IdentityException(IdentityErrorCode.WeakPassword);
        return (await WorkAsync(password, null, cancellationToken).ConfigureAwait(false)).Created;
    }

    public async Task<bool> VerifyAsync(Secret password, PasswordCredential credential, CancellationToken cancellationToken = default) =>
        password.Expose().Length != 0 && (await WorkAsync(password, credential, cancellationToken).ConfigureAwait(false)).Match;

    public bool NeedsRehash(PasswordCredential credential) => credential.Parameters?.Algorithm switch
    {
        "argon2id" => migrateFromArgon2id || (writeArgon2id && Argon2idPasswordHasher.Profile(credential) == 19456),
        null or PasswordIdentityService.Algorithm => writeArgon2id || pb.NeedsRehash(credential),
        _ => false
    };
}
