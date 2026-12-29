using Udibo.OAuth2.Testing.Contracts;
using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Identity;

internal sealed partial class IdentityControl
{
    private sealed record Account(string Id, string Login, string Email) : IUser
    {
        internal bool Verified;
        internal PasswordCredential? Credential;
        internal Secret? Legacy;
    }
    private sealed class Capture
    {
        internal readonly JsonArray Outbox = new();
        internal readonly JsonArray Events = new();
        internal long Waited;
    }
    private sealed partial class State : IIdentityUserStore<Account>, ILegacyCredentialStore
    {
        private readonly AsyncLocal<Capture?> capture = new();
        private readonly Dictionary<string, Account> accounts = new(StringComparer.Ordinal);
        private readonly Lock accountGate = new();
        private readonly PasswordIdentityService passwords;
        private readonly IdentityService<Account> service;

        private Task CaptureEventAsync(IdentityEvent e, CancellationToken _)
        {
            var obj = new JsonObject { ["type"] = e.Type };
            if (e.Method.HasValue) obj["method"] = e.Method.Value == MfaMethod.Totp ? "totp" : "recovery";
            if (e.CredentialId != null) obj["credential_id"] = e.CredentialId;
            if (e.MultiDevice != null) obj["multi_device"] = e.MultiDevice;
            if (e.UserVerified != null) obj["user_verified"] = e.UserVerified;
            if (e.RemainingRecoveryCodes.HasValue) obj["remaining_recovery_codes"] = e.RemainingRecoveryCodes.Value;
            if (e.Email != null) obj["email"] = e.Email;
            if (e.Flow != null) obj["flow"] = e.Flow;
            if (e.Hook != null) obj["hook"] = e.Hook;
            if (e.Invalidated != null) obj["invalidated"] = e.Invalidated;
            if (e.SessionsRevoked != null) obj["sessions_revoked"] = e.SessionsRevoked;
            if (e.Error != null) obj["error"] = e.Error;
            if (e.Identifier != null) obj["identifier"] = e.Identifier;
            if (e.UserId != null) obj["user_id"] = e.UserId;
            if (e.VerifierId != null) obj["verifier_id"] = e.VerifierId;
            if (e.Reason != null) obj["reason"] = e.Reason;
            if (e.Failures != null) obj["failures"] = e.Failures;
            if (e.Enforced != null) obj["enforced"] = e.Enforced;
            if (e.LockedUntil != null) obj["locked_until_ms"] = e.LockedUntil.Value.ToUnixTimeMilliseconds();
            if (e.RetryAfter != null) obj["retry_after_ms"] = (long)e.RetryAfter.Value.TotalMilliseconds;
            capture.Value!.Events.Add(obj); return Task.CompletedTask;
        }
        private DefaultRateLimiter? Limiter(JsonObject settings, string key)
        {
            if (!settings.ContainsKey(key)) return null;
            var rate = Object(settings[key]);
            Check(rate, "limit", "window_ms");
            return new(this, clock, (int?)rate["limit"] ?? 10, Duration(rate, "window_ms"));
        }
        private IdentityService<Account> CreateService(JsonObject config)
        {
            var mail = Settings(config, "mail");
            Check(mail, "codes");
            var codes = Settings(mail, "codes");
            Check(codes, "digits", "ttl_ms", "max_attempts");
            var legacy = Settings(config, "legacy");
            Check(legacy, "id");
            var limits = Settings(config, "rate_limits");
            Check(limits, "sign_in", "default");
            var fallback = Limiter(limits, "default");
            var resolver = Settings(config, "resolver");
            Check(resolver, "returns", "password", "login");
            string? mode = (string?)resolver["returns"];
            if (config.ContainsKey("resolver") && (mode is not ("none" or "create" or "existing" or "fail" or "not_checked") ||
                (mode == "create") != resolver.ContainsKey("password") || (mode == "existing") != resolver.ContainsKey("login"))) throw new FormatException();
            return new(new()
            {
                Users = this,
                MailLimiter = fallback,
                Codes = mail.ContainsKey("codes") ? new EmailOtpService(this, clock, (int?)codes["digits"] ?? 6, Duration(codes, "ttl_ms"), (int?)codes["max_attempts"] ?? 5) : null,
                SendCodeAsync = mail.ContainsKey("codes") ? SendCodeAsync : null,
                Mail = config.ContainsKey("mail") ? new IdentityMail { Tokens = new(this, clock), SendAsync = DeliverAsync } : null,
                LegacyVerifiers = config.ContainsKey("legacy") ? [LegacyPasswordVerifier.Pbkdf2(id: (string?)legacy["id"] ?? "pbkdf2")] : [],
                Passwords = passwords,
                Clock = clock,
                FailedSignInFloor = Duration(config, "failed_sign_in_floor_ms") ?? TimeSpan.FromMilliseconds(250),
                DelayAsync = (wait, _) => { capture.Value!.Waited += (long)wait.TotalMilliseconds; return Task.CompletedTask; },
                OnEventAsync = CaptureEventAsync,
                Logger = StderrLogger.Instance,
                Lockout = config.ContainsKey("lockout") ? policy : null,
                LogOnly = (bool?)config["log_only"] ?? false,
                SignInLimiter = Limiter(limits, "sign_in") ?? fallback,
                ResolveUnknownIdentifierAsync = mode == null ? null : async (id, password, ct) =>
                {
                    switch (mode)
                    {
                        case "create" when password.MatchesPresented(Text(resolver["password"])):
                            return await CreateAsync(new() { ["login"] = id, ["email"] = id.Contains('@', StringComparison.Ordinal) ? id : "" }, await passwords.HashAsync(password, ct).ConfigureAwait(false), ct).ConfigureAwait(false);
                        case "fail": throw new IOException();
                        case "not_checked": throw new PasswordNotCheckedException();
                        case "existing": lock (accountGate) return accounts.Values.FirstOrDefault(x => x.Login == Text(resolver["login"]));
                        default: return null;
                    }
                }
            });
        }
        private Account Add(JsonObject args, PasswordCredential? credential)
        {
            string login = Text(args["login"]), email = Text(args["email"]);
            lock (accountGate)
            {
                if (accounts.Values.Any(x => x.Login == login || login.Length != 0 && x.Email == login || email.Length != 0 && (x.Login == email || x.Email == email))) throw new IdentityException(IdentityErrorCode.IdentifierTaken);
                var user = new Account($"user-{accounts.Count + 1}", login, email) { Credential = credential, Legacy = args["legacy"] != null ? new Secret(Text(args["legacy"])) : null };
                accounts.Add(user.Id, user);
                return user;
            }
        }
        private async Task<JsonObject> AccountAsync(Call call, CancellationToken ct)
        {
            var args = call.Args;
            Account? user;
            switch (call.Op)
            {
                case "sign_up": user = await service.SignUpAsync(new() { ["login"] = Text(args["login"]), ["email"] = Text(args["email"]) }, new(Text(args["password"])), ct).ConfigureAwait(false); break;
                case "sign_in": user = await service.SignInAsync(Text(args["identifier"]), new(Text(args["password"])), ct).ConfigureAwait(false); break;
                case "reset_sign_in_throttle": await service.ResetSignInThrottleAsync(Text(args["identifier"]), ct).ConfigureAwait(false); return new();
                case "users.import":
                case "users.seed":
                    try { user = Add(args, null); }
                    catch (IdentityException ex) when (ex.Code == IdentityErrorCode.IdentifierTaken) { throw new FormatException("Duplicate seed account.", ex); }
                    break;
                default:
                    lock (accountGate)
                    {
                        var record = accounts.GetValueOrDefault(Text(args["id"])); var credential = record?.Credential;
                        JsonObject? parameters = null;
                        if (credential?.Parameters is { } p)
                        {
                            parameters = new JsonObject { ["algorithm"] = p.Algorithm, ["iterations"] = p.Iterations };
                            if (p.Settings is not null) parameters["settings"] = p.Settings;
                        }
                        return new() { ["has_credential"] = credential != null, ["legacy"] = record?.Legacy is not null, ["verified"] = record?.Verified ?? false, ["credential_params"] = parameters };
                    }
            }
            return new() { ["user_id"] = user?.Id };
        }

        public async Task<Secret?> GetLegacyCredentialAsync(string userId, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.get_legacy_credential", cancellationToken).ConfigureAwait(false);
            lock (accountGate) return accounts.GetValueOrDefault(userId)?.Legacy;
        }
        public async Task<bool> UpgradeCredentialAsync(string userId, Secret expected, PasswordCredential replacement, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.replace_credential", cancellationToken).ConfigureAwait(false);
            lock (accountGate)
            {
                if (!accounts.TryGetValue(userId, out var user) || user.Credential != null || user.Legacy?.Matches(expected) != true) return false;
                user.Credential = replacement;
                user.Legacy = null;
                return true;
            }
        }
        public async Task ClearLegacyCredentialAsync(string userId, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.clear_legacy_credential", cancellationToken).ConfigureAwait(false);
            lock (accountGate) if (accounts.TryGetValue(userId, out var user)) user.Legacy = null;
        }
        public async Task<Account> CreateAsync(JsonObject profile, PasswordCredential credential, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.create", cancellationToken).ConfigureAwait(false);
            return Add(profile, credential);
        }
        public async Task<Account?> FindByIdentifierAsync(string identifier, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.find_by_identifier", cancellationToken).ConfigureAwait(false);
            lock (accountGate) return accounts.Values.FirstOrDefault(x => x.Login == identifier || x.Email.Length != 0 && x.Email == identifier);
        }
        public async Task<PasswordCredential?> GetCredentialAsync(string userId, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.get_credential", cancellationToken).ConfigureAwait(false);
            lock (accountGate) return accounts.GetValueOrDefault(userId)?.Credential;
        }
        private Dictionary<string, string> userSessions = new(StringComparer.Ordinal);
        private static bool Same(PasswordCredential? left, PasswordCredential? right) => left is null ? right is null :
            right is not null && left.Hash.Matches(right.Hash) && left.Salt == right.Salt && left.Parameters == right.Parameters;
        public async Task<Account?> FindByEmailAsync(string email, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.find_by_email", cancellationToken).ConfigureAwait(false);
            lock (accountGate) return accounts.Values.FirstOrDefault(x => x.Email.Length > 0 && x.Email == email);
        }
        public async Task<string?> EmailOfAsync(Account user, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.email_of", cancellationToken).ConfigureAwait(false);
            lock (accountGate) return accounts.GetValueOrDefault(user.Id)?.Email is { Length: > 0 } email ? email : null;
        }
        public async Task MarkEmailVerifiedAsync(string userId, string? email = null, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.mark_email_verified", cancellationToken).ConfigureAwait(false);
            lock (accountGate) if (accounts.TryGetValue(userId, out var user) && (email == null || user.Email == email)) user.Verified = true;
        }
        public async Task SetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.set_credential", cancellationToken).ConfigureAwait(false);
            lock (accountGate) if (accounts.TryGetValue(userId, out var user)) user.Credential = credential;
        }
        public async Task<int> ResetCredentialAsync(string userId, PasswordCredential credential, CancellationToken cancellationToken = default)
        {
            await HitAsync("users.reset_credential", cancellationToken).ConfigureAwait(false);
            lock (accountGate)
            {
                if (!accounts.TryGetValue(userId, out var user)) return 0;
                var keys = userSessions.Where(pair => pair.Value == userId).Select(pair => pair.Key).ToArray();
                var staged = user with { Credential = credential };
                staged.Legacy = null;
                var sessions = new Dictionary<string, string>(userSessions, StringComparer.Ordinal);
                foreach (var key in keys) sessions.Remove(key);
                CheckReset(ResetStep.Credential);
                CheckReset(ResetStep.Legacy);
                CheckReset(ResetStep.Sessions);
                accounts[userId] = staged;
                userSessions = sessions;
                return keys.Length;
            }
        }
        public async Task<bool> ReplaceCredentialAsync(string userId, PasswordCredential? expected, PasswordCredential replacement, CancellationToken cancellationToken = default)
        {
            if (await HitAsync("users.replace_credential", cancellationToken).ConfigureAwait(false)) return false;
            lock (accountGate)
            {
                if (!accounts.TryGetValue(userId, out var user) || !Same(user.Credential, expected)) return false;
                user.Credential = replacement;
                return true;
            }
        }
    }
}
