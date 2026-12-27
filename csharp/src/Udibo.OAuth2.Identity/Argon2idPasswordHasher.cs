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

    private static async Task<Secret> DeriveAsync(Secret password, string salt, int memory, CancellationToken ct)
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
        int memory = credential.Parameters?.Settings switch
        {
            Settings => 32768,
            "v=19,m=19456,p=1" => 19456,
            "v=19,m=65536,p=1" => 65536,
            _ => 0
        };
        if (credential.Parameters is not { Algorithm: "argon2id", Iterations: 2 } || memory == 0 ||
            credential.Salt is not { Length: 32 } || credential.Salt.AsSpan().ContainsAnyExcept(HexDigits) ||
            credential.Hash is null || credential.Hash.Expose().Length != 64)
        {
            _ = await HashAsync(password, cancellationToken).ConfigureAwait(false);
            return false;
        }
        var computed = await DeriveAsync(password, credential.Salt, memory, cancellationToken).ConfigureAwait(false);
        return computed.Matches(credential.Hash);
    }

    public bool NeedsRehash(PasswordCredential credential) => credential.Parameters?.Settings == "v=19,m=19456,p=1";
}

internal sealed class MixedPasswordHasher(bool writeArgon2id, bool migrateFromArgon2id, int iterations) : IPasswordHasher
{
    private readonly IPasswordHasher argon = PasswordIdentityService.Argon2id();
    private readonly PasswordIdentityService pb = new(iterations);

    public Task<PasswordCredential> HashAsync(Secret password, CancellationToken cancellationToken = default) =>
        (writeArgon2id ? argon : pb).HashAsync(password, cancellationToken);

    public Task<bool> VerifyAsync(Secret password, PasswordCredential credential, CancellationToken cancellationToken = default) =>
        (credential.Parameters?.Algorithm == "argon2id" ? argon : pb).VerifyAsync(password, credential, cancellationToken);

    public bool NeedsRehash(PasswordCredential credential) => credential.Parameters?.Algorithm switch
    {
        "argon2id" => migrateFromArgon2id || (writeArgon2id && argon.NeedsRehash(credential)),
        null or PasswordIdentityService.Algorithm => writeArgon2id || pb.NeedsRehash(credential),
        _ => false
    };
}
