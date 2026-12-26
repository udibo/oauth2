using System.Collections.Immutable;
using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Identity;
internal sealed partial class IdentityControl
{
    private sealed partial class State : IMfaStore
    {
        private readonly MemoryMfaStore factors = new();
        private readonly MfaService mfa;
        private MfaService CreateMfa(JsonObject settings)
        {
            Check(settings, "rate_limit", "totp", "log_only", "recovery_code_count");
            var rate = Settings(settings, "rate_limit");
            Check(rate, "limit", "window_ms");
            var totp = Settings(settings, "totp");
            Check(totp, "algorithm", "digits", "period_ms", "windows");
            int period = (int?)totp["period_ms"] ?? 30000;
            if (period % 1000 != 0) throw new FormatException();
            return new(new()
            {
                Store = this,
                Clock = clock,
                OnEventAsync = CaptureEventAsync,
                Logger = StderrLogger.Instance,
                LogOnly = (bool?)settings["log_only"] ?? false,
                RateLimiter = settings.ContainsKey("rate_limit") ? new DefaultRateLimiter(this, clock, (int?)rate["limit"] ?? 10, Duration(rate, "window_ms")) : null,
                Algorithm = (string?)totp["algorithm"] switch { null or "SHA-1" => TotpAlgorithm.Sha1, "SHA-256" => TotpAlgorithm.Sha256, "SHA-512" => TotpAlgorithm.Sha512, _ => throw new FormatException() },
                Digits = (int?)totp["digits"] ?? 6,
                PeriodSeconds = period / 1000,
                Windows = (int?)totp["windows"] ?? 1,
                RecoveryCodeCount = (int?)settings["recovery_code_count"] ?? 10
            });
        }
        private async Task<JsonObject> ExecuteMfaAsync(Call call, string user, CancellationToken ct)
        {
            var args = call.Args;
            static JsonArray Codes(ImmutableArray<Secret> codes) => Names(codes.Select(c => c.Expose()));
            switch (call.Op)
            {
                case "mfa_store.activate":
                    var key = new Secret(Text(args["secret"]));
                    await factors.SetPendingTotpAsync(user, key, ct).ConfigureAwait(false);
                    return new() { ["activated"] = await factors.ActivateTotpAsync(user, key, Number(args["step"]), [], ct).ConfigureAwait(false) };
                case "mfa.start_enrollment":
                    var row = await mfa.StartEnrollmentAsync(user, Text(args["issuer"]), Text(args["account_name"]), ct).ConfigureAwait(false);
                    return new() { ["secret"] = row.Base32.Expose(), ["provisioning_uri"] = row.ProvisioningUri.Expose() };
                case "mfa.confirm_enrollment":
                    var result = await mfa.ConfirmEnrollmentAsync(user, new(Text(args["code"])), ct).ConfigureAwait(false);
                    return result is MfaEnrollmentConfirmation.Confirmed ok ? new() { ["confirmed"] = true, ["recovery_codes"] = Codes(ok.RecoveryCodes) } : new() { ["confirmed"] = false, ["recovery_codes"] = new JsonArray() };
                case "mfa.verify":
                    MfaMethod? method = (string?)args["method"] switch { null => null, "totp" => MfaMethod.Totp, "recovery" => MfaMethod.Recovery, _ => throw new FormatException() };
                    return await mfa.VerifyAsync(user, new(Text(args["code"])), method, ct).ConfigureAwait(false) switch
                    {
                        MfaVerification.Totp => new() { ["valid"] = true, ["method"] = "totp", ["reason"] = null, ["remaining_recovery_codes"] = null },
                        MfaVerification.Recovery r => new() { ["valid"] = true, ["reason"] = null, ["method"] = "recovery", ["remaining_recovery_codes"] = r.RemainingRecoveryCodes },
                        var other => new() { ["valid"] = false, ["method"] = null, ["remaining_recovery_codes"] = null, ["reason"] = other is MfaVerification.Replayed ? "replayed" : "invalid" }
                    };
                case "mfa.regenerate_recovery_codes": return new() { ["recovery_codes"] = Codes(await mfa.RegenerateRecoveryCodesAsync(user, ct).ConfigureAwait(false)) };
                case "mfa.disable": await mfa.DisableAsync(user, ct).ConfigureAwait(false); return new();
                case "mfa.status": return new() { ["status"] = (await mfa.EnrollmentStatusAsync(user, ct).ConfigureAwait(false)) switch { MfaEnrollmentStatus.Active => "active", MfaEnrollmentStatus.Pending => "pending", _ => "none" } };
                default: throw new FormatException();
            }
        }
        public async Task<MfaTotpRecord?> GetTotpAsync(string userId, CancellationToken cancellationToken = default)
        {
            await HitAsync("mfa_store.get", cancellationToken).ConfigureAwait(false);
            return await factors.GetTotpAsync(userId, cancellationToken).ConfigureAwait(false);
        }
        public async Task SetPendingTotpAsync(string userId, Secret secretBase32, CancellationToken cancellationToken = default)
        {
            await factors.SetPendingTotpAsync(userId, secretBase32, cancellationToken).ConfigureAwait(false);
        }
        public async Task<bool> ActivateTotpAsync(string userId, Secret secretBase32, long lastStep, ImmutableArray<string> recoveryHashes, CancellationToken cancellationToken = default)
        {
            await HitAsync("mfa_store.confirm", cancellationToken).ConfigureAwait(false);
            return await factors.ActivateTotpAsync(userId, secretBase32, lastStep, recoveryHashes, cancellationToken).ConfigureAwait(false);
        }
        public async Task ClearTotpAsync(string userId, CancellationToken cancellationToken = default)
        {
            await HitAsync("mfa_store.disable", cancellationToken).ConfigureAwait(false);
            await factors.ClearTotpAsync(userId, cancellationToken).ConfigureAwait(false);
        }
        public async Task<bool> AdvanceLastStepAsync(string userId, Secret secretBase32, long timeStep, CancellationToken cancellationToken = default)
        {
            await HitAsync("mfa_store.advance", cancellationToken).ConfigureAwait(false);
            return await factors.AdvanceLastStepAsync(userId, secretBase32, timeStep, cancellationToken).ConfigureAwait(false);
        }
        public async Task<ImmutableArray<string>> GetRecoveryHashesAsync(string userId, CancellationToken cancellationToken = default)
        {
            return await factors.GetRecoveryHashesAsync(userId, cancellationToken).ConfigureAwait(false);
        }
        public async Task<bool> SetRecoveryHashesAsync(string userId, ImmutableArray<string> hashes, Secret? expectedKey = null, CancellationToken cancellationToken = default)
        {
            await HitAsync("mfa_store.rotate_recovery", cancellationToken).ConfigureAwait(false);
            return await factors.SetRecoveryHashesAsync(userId, hashes, expectedKey, cancellationToken).ConfigureAwait(false);
        }
        public async Task<bool> ConsumeRecoveryHashAsync(string userId, string hash, CancellationToken cancellationToken = default)
        {
            await HitAsync("mfa_store.spend_recovery", cancellationToken).ConfigureAwait(false);
            return await factors.ConsumeRecoveryHashAsync(userId, hash, cancellationToken).ConfigureAwait(false);
        }
    }
}
