using Microsoft.Extensions.Logging;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed partial class SignInHooks
{
    [Fact]
    public void SessionTimeProviderUsesInstantsAcrossOffsets()
    {
        var now = DateTimeOffset.UnixEpoch.AddDays(1);
        var clock = new ManualClock(now);
        var row = new SessionSummary("opaque-row", now, now.ToOffset(TimeSpan.FromHours(5))) { UserAgent = "browser", Location = "region" };
        Assert.True(IdentitySessions.IsRecentlyAuthenticated(row.LastSeenAt, TimeSpan.Zero, clock));
        clock.Advance(TimeSpan.FromTicks(1));
        Assert.False(IdentitySessions.IsRecentlyAuthenticated(row.CreatedAt, TimeSpan.Zero, clock));
    }
    private sealed record User(string Id) : IUser;
    private sealed class RecordingOtpStore : IOtpStore
    {
        private readonly MemoryOtpStore inner = new();
        internal List<string> Attempted { get; } = [];
        public Task CreateAsync(OtpRecord record, CancellationToken cancellationToken = default) => inner.CreateAsync(record, cancellationToken);
        public Task<OtpRecord?> FindActiveAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default) => inner.FindActiveAsync(email, purpose, cancellationToken);
        public Task<int> RecordAttemptAsync(string id, CancellationToken cancellationToken = default)
        {
            Attempted.Add(id);
            return inner.RecordAttemptAsync(id, cancellationToken);
        }
        public Task<bool> ConsumeAsync(string id, CancellationToken cancellationToken = default) => inner.ConsumeAsync(id, cancellationToken);
        public Task InvalidateByIdAsync(string id, CancellationToken cancellationToken = default) => inner.InvalidateByIdAsync(id, cancellationToken);
        public Task InvalidateAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default) => inner.InvalidateAsync(email, purpose, cancellationToken);
    }
    private sealed class Dependencies : IIdentityUserStore<User>, ILegacyCredentialStore, IAccountLockout, IRateLimiter, ILogger, IRevocableSessionService
    {
        internal CancellationTokenSource? CancelOnCommit;
        internal bool Revoked;
        public Task<User?> FindByEmailAsync(string email, CancellationToken cancellationToken = default) => Task.FromResult<User?>(new User("abc"));
        public Task<int> RevokeAllByUserAsync(string userId, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            Revoked = true;
            return Task.FromResult(1);
        }
        public Task<int> RevokeOthersAsync(string userId, string keepSessionId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<string?> EmailOfAsync(User user, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task MarkEmailVerifiedAsync(string userId, string? email = null, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task SetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public async Task<int> ResetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default)
        {
            Stored = credential;
            if (CancelOnCommit != null) await CancelOnCommit.CancelAsync().ConfigureAwait(false);
            return 1;
        }
        internal PasswordCredential? Stored;
        public Task<Secret?> GetLegacyCredentialAsync(string userId, CancellationToken cancellationToken = default) => Task.FromResult<Secret?>(new Secret("import"));
        public Task<bool> UpgradeCredentialAsync(string userId, Secret expected, PasswordCredential replacement, CancellationToken cancellationToken = default) => Task.FromResult(false);
        public Task ClearLegacyCredentialAsync(string userId, CancellationToken cancellationToken = default) => throw new InvalidOperationException();
        internal LockoutStatus? Reservation = new(1, null);
        internal bool FailWrite, MissWrite, Released;
        internal int Logs;
        public Task<User> CreateAsync(JsonObject profile, PasswordCredential credential, CancellationToken cancellationToken = default)
        {
            if (profile.ContainsKey("password")) throw new IOException();
            Stored = credential;
            return Task.FromResult(new User("abc"));
        }
        public Task<User?> FindByIdentifierAsync(string identifier, CancellationToken cancellationToken = default) => Task.FromResult<User?>(identifier == "absent" ? null : new User("abc"));
        public Task<PasswordCredential?> GetCredentialAsync(string userId, CancellationToken cancellationToken = default) => Task.FromResult(Stored);
        public Task<bool> ReplaceCredentialAsync(string userId, PasswordCredential? expected, PasswordCredential replacement, CancellationToken cancellationToken = default)
        {
            if (FailWrite) throw new IOException();
            Stored = MissWrite ? null : replacement;
            return Task.FromResult(!MissWrite);
        }
        public Task<RateLimitResult> CheckAsync(string key, CancellationToken cancellationToken = default) => Task.FromResult<RateLimitResult>(null!);
        public Task<LockoutStatus> StatusAsync(string userId, CancellationToken cancellationToken = default) => Task.FromResult(new LockoutStatus(0, null));
        public Task<LockoutStatus> ReserveAttemptAsync(string userId, CancellationToken cancellationToken = default) => Task.FromResult(Reservation!);
        public Task<bool> ReleaseAttemptAsync(string userId, CancellationToken cancellationToken = default) => Task.FromResult(Released = true);
        public Task ResetAsync(string key, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Logs++;
            throw new IOException();
        }
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MixedRefusalWork(bool writer)
    {
        var ct = TestContext.Current.CancellationToken;
        var calls = new List<string>();
        Task<Secret> Record(string operation)
        {
            calls.Add(operation);
            return Task.FromResult(new Secret(new string('1', 64)));
        }
        var policy = new MixedPasswordHasher(writer, false, 8)
        {
            Pbkdf2 = (_, _, cost, _) => Record($"pb:{cost}"),
            Argon2id = (_, _, memory, _) => Record($"argon:{memory}")
        };
        var hooks = new Dependencies();
        var service = new IdentityService<User>(new() { Users = hooks, Passwords = policy, FailedSignInFloor = TimeSpan.Zero });
        PasswordCredential Row(string algorithm, string? settings, int cost) => new()
        {
            Salt = new string('a', 32),
            Hash = new Secret(new string('0', 64)),
            Parameters = new(algorithm, cost) { Settings = settings }
        };
        foreach (var (name, row) in new (string, PasswordCredential?)[]
        {
            ("absent", null), ("abc", null), ("abc", Row("pbkdf2-sha256", null, 8)),
            ("abc", Row("argon2id", "v=19,m=32768,p=1", 2)), ("abc", Row("unknown", null, 8)),
            ("abc", Row("argon2id", null, 2)), ("abc", Row("pbkdf2-sha256", null, 10_000_001)),
            ("abc", new PasswordCredential { Salt = "\uD800", Hash = new Secret("unreadable"), Parameters = new("pbkdf2-sha256", 3) }),
            ("abc", Row("pbkdf2-sha256", null, 9))
        })
        {
            hooks.Stored = row;
            calls.Clear();
            Assert.Null(await service.SignInAsync(name, new Secret("wrong"), ct));
            Assert.Equal(["pb:8", "pb:1", "argon:19456", "argon:32768", "argon:65536"], calls);
        }
        hooks.Stored = Row("pbkdf2-sha256", null, 3);
        calls.Clear();
        Assert.Null(await service.SignInAsync("abc", new Secret("wrong"), ct));
        Assert.Equal(["pb:3", "pb:6", "argon:19456", "argon:32768", "argon:65536"], calls);
    }

    [Fact]
    public async Task NativeProfileValidation()
    {
        var ct = TestContext.Current.CancellationToken;
        var policy = PasswordIdentityService.Mixed(writeArgon2id: true, iterations: 8);
        var password = new Secret("forest owl");
        const string salt = "00112233445566778899aabbccddeeff";
        foreach (var (memory, digest) in new[]
        {
            (19456, "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250"),
            (65536, "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e")
        })
        {
            var row = new PasswordCredential { Salt = salt, Hash = new Secret(digest), Parameters = new("argon2id", 2) { Settings = $"v=19,m={memory},p=1" } };
            Assert.True(await policy.VerifyAsync(password, row, ct));
            Assert.Equal(memory == 19456, policy.NeedsRehash(row));
            var argon = PasswordIdentityService.Argon2id();
            Assert.False(await argon.VerifyAsync(password, new() { Salt = salt.ToUpperInvariant(), Hash = row.Hash, Parameters = row.Parameters }, ct));
            Assert.False(await argon.VerifyAsync(password, new() { Salt = salt, Hash = new Secret("bad"), Parameters = row.Parameters }, ct));
            Assert.False(await argon.VerifyAsync(password, new() { Salt = salt, Hash = row.Hash, Parameters = new("argon2id", 2) }, ct));
        }
        var pb = new PasswordIdentityService(8);
        var original = await pb.HashAsync(password, ct);
        foreach (var p in new[] { new PasswordHashParams(PasswordIdentityService.Algorithm, 8) { Settings = "extra" }, new PasswordHashParams(PasswordIdentityService.Algorithm, 10_000_001) })
            Assert.False(await pb.VerifyAsync(password, new() { Salt = p.Settings == null ? salt : original.Salt, Hash = p.Settings == null ? new Secret("88903a0c0fca9750226f54d8a9e1e208f09d50f8616f415ebaa7ca9c670c40fd") : original.Hash, Parameters = p }, ct));
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordIdentityService.Mixed(iterations: 10_000_001));
    }

    [Fact]
    public async Task NativePasswordFormatRollback()
    {
        var ct = TestContext.Current.CancellationToken;
        var password = new Secret("test owl");
        var hooks = new Dependencies { Stored = await new PasswordIdentityService(1000).HashAsync(password, ct) };
        IdentityService<User> Service(IPasswordHasher policy) => new(new() { Users = hooks, Passwords = policy });
        var forward = Service(PasswordIdentityService.Mixed(writeArgon2id: true));
        Assert.NotNull(await forward.SignInAsync("abc", password, ct));
        var upgraded = hooks.Stored;
        Assert.Equal("argon2id", upgraded?.Parameters?.Algorithm);
        Assert.NotNull(await Service(PasswordIdentityService.Mixed()).SignInAsync("abc", password, ct));
        Assert.Same(upgraded, hooks.Stored);
        var reverse = Service(PasswordIdentityService.Mixed(migrateFromArgon2id: true));
        Assert.Null(await reverse.SignInAsync("abc", new Secret("wrong"), ct));
        Assert.Same(upgraded, hooks.Stored);
        Assert.NotNull(await reverse.SignInAsync("abc", password, ct));
        Assert.Equal(PasswordIdentityService.Algorithm, hooks.Stored?.Parameters?.Algorithm);
        Assert.NotNull(await Service(new PasswordIdentityService()).SignInAsync("abc", password, ct));
    }

    [Fact]
    public async Task CustomProtectionAndHashUpgrade()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock();
        var password = new Secret("password");
        var old = await new PasswordIdentityService(10).HashAsync(password, ct);
        var hooks = new Dependencies { Stored = old };
        var throttled = new IdentityService<User>(new() { Users = hooks, SignInLimiter = hooks, NormalizeIdentifier = Identifiers.FoldEmail });
        await throttled.ResetSignInThrottleAsync(" ABC ", ct);
        var error = await Assert.ThrowsAsync<IdentityException>(() => throttled.SignInAsync("abc", password, ct));
        Assert.Equal(IdentityErrorCode.RateLimited, error.Code);
        TimeSpan? remaining = null;
        var service = new IdentityService<User>(new()
        {
            Users = hooks,
            Lockout = hooks,
            Passwords = new PasswordIdentityService(11),
            Clock = clock,
            Logger = hooks,
            FailedSignInFloor = TimeSpan.FromSeconds(10),
            DelayAsync = (delay, _) => { remaining = delay; return Task.CompletedTask; },
            OnEventAsync = (_, _) => { clock.Advance(TimeSpan.FromMinutes(1)); throw new IOException(); }
        });
        hooks.Reservation = null;
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SignInAsync("abc", password, ct));
        hooks.Reservation = new(2, clock.GetUtcNow().AddHours(1));
        Assert.Null(await service.SignInAsync("abc", password, ct));
        Assert.True(hooks.Released);
        Assert.InRange(remaining!.Value, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(10));
        hooks.Reservation = new(1, null);
        hooks.FailWrite = true;
        Assert.NotNull(await service.SignInAsync("abc", password, ct));
        Assert.Same(old, hooks.Stored);
        hooks.FailWrite = false;
        Assert.NotNull(await service.SignInAsync("abc", password, ct));
        Assert.Equal(11, hooks.Stored?.Parameters?.Iterations);
        hooks.Stored = old;
        hooks.MissWrite = true;
        Assert.Null(await service.SignInAsync("abc", password, ct));
        Assert.True(hooks.Logs > 0);
    }

    private sealed class PausedVerifier : ILegacyPasswordVerifier
    {
        public string Id => "paused";
        internal TaskCompletionSource<bool> Decision { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool CanVerify(Secret encoded) => true;
        public Task<bool> VerifyAsync(Secret password, Secret encoded, CancellationToken cancellationToken = default)
        {
            Started.TrySetResult();
            return Decision.Task.WaitAsync(cancellationToken);
        }
    }

    [Fact]
    public async Task ResetDuringImportAndExhaustedVerifier()
    {
        var ct = TestContext.Current.CancellationToken;
        var hooks = new Dependencies();
        var hasher = new PasswordIdentityService(10);
        var verifier = new PausedVerifier();
        IdentityService<User> Create() => new(new()
        {
            Users = hooks,
            Lockout = hooks,
            Passwords = hasher,
            LegacyVerifiers = [verifier],
            FailedSignInFloor = TimeSpan.Zero
        });
        var old = new Secret("old password");
        var attempt = Create().SignInAsync("abc", old, ct);
        await verifier.Started.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
        hooks.Stored = await hasher.HashAsync(new Secret("new password"), ct);
        verifier.Decision.SetResult(true);
        Assert.Null(await attempt.ConfigureAwait(true));
        hooks.Stored = null;
        hooks.Reservation = new(10, DateTimeOffset.UnixEpoch.AddHours(1), true);
        verifier = new PausedVerifier();
        verifier.Decision.SetException(new PasswordNotCheckedException("capacity"));
        Assert.Null(await Create().SignInAsync("abc", old, ct));
        Assert.True(hooks.Released);
        await Assert.ThrowsAsync<PasswordNotCheckedException>(() => LegacyPasswordVerifier.VerifyLegacyPasswordAsync([verifier], old, new Secret("hash"), ct));
    }

    [Fact]
    public async Task ResetCompletesCleanupAfterRequestCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        using var request = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var hooks = new Dependencies { CancelOnCommit = request };
        var tokens = new TokenFlowService(new MemoryTokenFlowStore());
        var service = new IdentityService<User>(new()
        {
            Users = hooks,
            Sessions = hooks,
            Passwords = new PasswordIdentityService(10),
            Mail = new() { Tokens = tokens, SendAsync = (_, _) => Task.CompletedTask }
        });
        var reset = await tokens.CreateAsync(TokenPurpose.PasswordReset, "abc", TimeSpan.FromMinutes(1), new JsonObject { ["email"] = "abc@example.org" }, cancellationToken: ct);
        var pending = await tokens.CreateAsync(TokenPurpose.SignIn, "abc", TimeSpan.FromMinutes(1), cancellationToken: ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => service.ResetPasswordAsync(reset.Token, new Secret("new password"), request.Token));
        Assert.True(hooks.Revoked);
        Assert.Null(await tokens.ValidateAsync(TokenPurpose.SignIn, pending.Token, ct));
    }

    [Fact]
    public async Task NullFromCustomMailLimiter()
    {
        var ct = TestContext.Current.CancellationToken;
        var hooks = new Dependencies();
        DeliveryMessage? sent = null;
        IdentityService<User> Create(bool observe) => new(new()
        {
            Users = hooks,
            LogOnly = observe,
            MailLimiters = System.Collections.Immutable.ImmutableDictionary<TokenPurpose, IRateLimiter>.Empty.Add(TokenPurpose.EmailVerification, hooks),
            Mail = new() { Tokens = new TokenFlowService(new MemoryTokenFlowStore()), BaseUrl = new Uri("https://example.org"), SendAsync = (message, _) => { sent = message; return Task.CompletedTask; } }
        });
        var error = await Assert.ThrowsAsync<IdentityException>(() => Create(false).RequestEmailVerificationAsync("abc", "abc@example.org", ct));
        Assert.Equal(IdentityErrorCode.RateLimited, error.Code);
        Assert.Null(sent);
        await Create(true).RequestEmailVerificationAsync("abc", "abc@example.org", ct);
        Assert.NotNull(sent?.Url);
        Assert.Equal("/verify-email", new Uri(sent.Url.Expose()).AbsolutePath);
    }

    [Fact]
    public async Task StandaloneCodeLimiterCannotDoubleChargeSignIn()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var limiter = new DefaultRateLimiter(new MemoryRateLimitStore(), clock, limit: 1);
        var otp = new EmailOtpService(new MemoryOtpStore(), clock, limiter: limiter);
        var options = new IdentityServiceOptions<User> { Users = new Dependencies(), Codes = otp, SendCodeAsync = (_, _) => Task.CompletedTask };
        Assert.Throws<ArgumentException>(() => new IdentityService<User>(options));
        Task<RequestedOtp> RequestAsync() => otp.RequestAsync("test@example.org", TokenPurpose.SignIn, (_, _, _) => Task.CompletedTask, ct);
        await RequestAsync();
        var error = await Assert.ThrowsAsync<IdentityException>(RequestAsync);
        Assert.Equal(IdentityErrorCode.RateLimited, error.Code);
    }

    [Fact]
    public async Task MissingAndLiveCodesEachReserveOneStoreAttempt()
    {
        var ct = TestContext.Current.CancellationToken;
        var store = new RecordingOtpStore();
        var service = new EmailOtpService(store, new ManualClock(DateTimeOffset.UnixEpoch));
        Secret? code = null;
        var requested = await service.RequestAsync("test@example.org", TokenPurpose.SignIn, (delivered, _, _) =>
        {
            code = delivered;
            return Task.CompletedTask;
        }, ct);

        Assert.Equal(VerifyOtpResult.Invalid, await service.VerifyAsync("ghost@example.org", TokenPurpose.SignIn, new Secret("123456"), ct));
        Assert.Single(store.Attempted);
        Assert.NotEqual(requested.Id, store.Attempted[0]);
        Assert.Equal(0, (await store.FindActiveAsync("test@example.org", TokenPurpose.SignIn, ct))!.Attempts);

        var wrong = new Secret(code!.Expose() == "000000" ? "111111" : "000000");
        Assert.Equal(VerifyOtpResult.Invalid, await service.VerifyAsync("test@example.org", TokenPurpose.SignIn, wrong, ct));
        Assert.Equal(2, store.Attempted.Count);
        Assert.Equal(requested.Id, store.Attempted[1]);
        Assert.Equal(1, (await store.FindActiveAsync("test@example.org", TokenPurpose.SignIn, ct))!.Attempts);
        Assert.Equal(VerifyOtpResult.Success, await service.VerifyAsync("test@example.org", TokenPurpose.SignIn, code!, ct));
    }

    [Fact]
    public async Task AccountCodeKeepsItsIssuanceSubject()
    {
        var ct = TestContext.Current.CancellationToken;
        var codes = new EmailOtpService(new MemoryOtpStore());
        Secret? delivered = null;
        await codes.RequestForSubjectAsync("test@example.org", TokenPurpose.SignIn, "account-a", (code, _, _) =>
        {
            delivered = code;
            return Task.CompletedTask;
        }, ct);
        Assert.Equal(VerifyOtpResult.Invalid, await codes.VerifyForSubjectAsync("test@example.org", TokenPurpose.SignIn, "account-b", delivered!, ct));
        Assert.Equal(VerifyOtpResult.Success, await codes.VerifyForSubjectAsync("test@example.org", TokenPurpose.SignIn, "account-a", delivered!, ct));
    }

    private sealed class ResetFailure : IRateLimiter
    {
        public Task<RateLimitResult> CheckAsync(string key, CancellationToken cancellationToken = default) => Task.FromResult(new RateLimitResult(true, 1, DateTimeOffset.MaxValue, TimeSpan.Zero));
        public Task ResetAsync(string key, CancellationToken cancellationToken = default) => throw new IOException();
    }

    [Fact]
    public async Task MfaAuditAndLimiterResetFailuresCannotUndoAnActivationAsync()
    {
        var hooks = new Dependencies();
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch.AddDays(1));
        var store = new MemoryMfaStore();
        var options = new MfaOptions { Store = store, Clock = clock, Logger = hooks, RateLimiter = new ResetFailure(), OnEventAsync = (_, _) => throw new IOException() };
        Assert.Throws<ArgumentOutOfRangeException>(() => new MfaService(options with { Windows = -1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MfaService(options with { RecoveryCodeCount = 0 }));
        var service = new MfaService(options);
        var row = await service.StartEnrollmentAsync("user", "issuer", "account", ct);
        var code = new Totp(clock).GenerateCode(row.Base32);
        Assert.IsType<MfaEnrollmentConfirmation.Confirmed>(await service.ConfirmEnrollmentAsync("user", code, ct));
        Assert.True(await service.IsEnrolledAsync("user", ct));
        Assert.Equal(2, hooks.Logs);
        await service.DisableAsync("user", ct);
        Assert.False(await store.SetRecoveryHashesAsync("user", ["stale"], row.Base32, ct));
        Assert.False(await store.AdvanceLastStepAsync("user", row.Base32, 5000, ct));
        Assert.Empty(await store.GetRecoveryHashesAsync("user", ct));
    }
}
