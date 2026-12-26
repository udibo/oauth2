using System.Collections.Immutable;
using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
internal sealed partial class IdentityControl
{
    private sealed partial class State : IPasskeyStore, IPasskeyChallengeStore
    {
        private readonly MemoryPasskeyStore credentialsStore = new();
        private readonly MemoryPasskeyChallengeStore pendingPasskeys;
        private PasskeyRelyingParty? relyingParty;
        private PasskeyService? passkeys;
        private void ConfigurePasskeys(JsonObject settings)
        {
            Check(settings, "rp_id", "rp_name", "origins", "top_origins", "related_origins", "user_verification", "max_passkeys_per_user", "challenge_ttl_ms", "algorithms", "rate_limit", "log_only");
            relyingParty = new(Text(settings["rp_id"]), Text(settings["rp_name"]), settings["origins"]!.AsArray().Select(Text), settings["top_origins"]?.AsArray().Select(Text)) { RelatedOrigins = [.. settings["related_origins"]?.AsArray().Select(Text) ?? []] };
            var rate = Settings(settings, "rate_limit");
            Check(rate, "limit", "window_ms");
            var options = new PasskeyServiceOptions
            {
                Store = this,
                Challenges = this,
                Clock = clock,
                OnEventAsync = CaptureEventAsync,
                Logger = StderrLogger.Instance,
                MaxPasskeysPerUser = (int?)settings["max_passkeys_per_user"] ?? 25,
                ChallengeLifetime = Duration(settings, "challenge_ttl_ms") ?? TimeSpan.FromMinutes(5),
                RequireUserVerification = (string?)settings["user_verification"] switch { null or "preferred" => false, "required" => true, _ => throw new FormatException() },
                LogOnly = (bool?)settings["log_only"] ?? false,
                RateLimiter = settings.ContainsKey("rate_limit") ? new DefaultRateLimiter(this, clock, (int?)rate["limit"] ?? 10, Duration(rate, "window_ms")) : null
            };
            if (settings["algorithms"] is { } algs) options = options with
            {
                Algorithms = [..algs.AsArray().Select(x=>Text(x) switch{
                "ES256"=>PasskeyAlgorithm.ES256,"RS256"=>PasskeyAlgorithm.RS256,"EdDSA"=>PasskeyAlgorithm.EdDSA,
                "ML-DSA-44"=>PasskeyAlgorithm.MLDsa44,"ML-DSA-65"=>PasskeyAlgorithm.MLDsa65,"ML-DSA-87"=>PasskeyAlgorithm.MLDsa87,_=>throw new FormatException()})]
            };
            passkeys = new(options);
        }
        private static JsonObject Credential(Passkey p) => new()
        {
            ["credential_id"] = p.CredentialId,
            ["user_id"] = p.UserId,
            ["rp_id"] = p.RpId,
            ["sign_count"] = p.SignCount,
            ["transports"] = Names(p.Transports),
            ["aaguid"] = p.Aaguid.ToString("D"),
            ["multi_device"] = p.MultiDevice,
            ["backed_up"] = p.BackedUp,
            ["name"] = p.Name,
            ["created_at_ms"] = p.CreatedAt.ToUnixTimeMilliseconds(),
            ["last_used_at_ms"] = p.LastUsedAt?.ToUnixTimeMilliseconds()
        };
        private async Task<JsonObject> ExecutePasskeysAsync(Call call, CancellationToken ct)
        {
            var api = passkeys ?? throw new FormatException();
            var rp = relyingParty!;
            var args = call.Args;
            string? id = (string?)args["user_id"];
            static JsonObject Started(PasskeyCeremony c) => new() { ["ceremony_id"] = c.CeremonyId.Expose(), ["options"] = c.Options };
            static JsonObject Finished(PasskeyResult result, bool registration)
            {
                if (result is PasskeyResult.Refused failure) return new() { ["status"] = "refused", ["reason"] = JsonNamingPolicy.SnakeCaseLower.ConvertName(failure.Reason.ToString()) };
                var accepted = (PasskeyResult.Accepted)result;
                var json = new JsonObject { ["status"] = registration ? "registered" : "verified", ["passkey"] = Credential(accepted.Passkey), ["user_verified"] = accepted.UserVerified };
                if (!registration) json["user_id"] = accepted.Passkey.UserId;
                return json;
            }
            JsonElement Response() => JsonElement.Parse(args["response"]?.ToJsonString() ?? "null");
            switch (call.Op)
            {
                case "passkeys.start_registration": return Started(await api.StartRegistrationAsync(rp, new(id!, Text(args["name"]), (string?)args["display_name"]), ct).ConfigureAwait(false));
                case "passkeys.start_authentication": return Started(await api.StartAuthenticationAsync(rp, id, cancellationToken: ct).ConfigureAwait(false));
                case "passkeys.finish_registration": return Finished(await api.FinishRegistrationAsync(rp, new(Text(args["ceremony_id"])), id!, Response(), (string?)args["name"], ct).ConfigureAwait(false), true);
                case "passkeys.finish_authentication": return Finished(await api.FinishAuthenticationAsync(rp, new(Text(args["ceremony_id"])), Response(), id, cancellationToken: ct).ConfigureAwait(false), false);
                case "passkeys.rename": return new() { ["renamed"] = await api.RenameAsync(id!, Text(args["credential_id"]), Text(args["name"]), ct).ConfigureAwait(false) };
                case "passkeys.remove": return new() { ["removed"] = await api.RemoveAsync(id!, Text(args["credential_id"]), ct).ConfigureAwait(false) };
                default: return new() { ["passkeys"] = new JsonArray((await api.ListAsync(id!, rp.Id, ct).ConfigureAwait(false)).Select(Credential).Cast<JsonNode>().ToArray()) };
            }
        }
        async Task<ImmutableArray<Passkey>> IPasskeyStore.ListAsync(string userId, string? rpId, CancellationToken cancellationToken)
        {
            await HitAsync("passkey_store.list", cancellationToken).ConfigureAwait(false);
            return await credentialsStore.ListAsync(userId, rpId, cancellationToken).ConfigureAwait(false);
        }
        async Task<Passkey?> IPasskeyStore.FindAsync(string credentialId, CancellationToken cancellationToken)
        {
            await HitAsync("passkey_store.find", cancellationToken).ConfigureAwait(false);
            return await credentialsStore.FindAsync(credentialId, cancellationToken).ConfigureAwait(false);
        }
        async Task<PasskeyAddResult> IPasskeyStore.AddAsync(Passkey passkey, int limit, CancellationToken cancellationToken)
        {
            await HitAsync("passkey_store.add", cancellationToken).ConfigureAwait(false);
            return await credentialsStore.AddAsync(passkey, limit, cancellationToken).ConfigureAwait(false);
        }
        async Task<bool> IPasskeyStore.RecordUseAsync(string credentialId, PasskeyUse use, CancellationToken cancellationToken)
        {
            await HitAsync("passkey_store.record_use", cancellationToken).ConfigureAwait(false);
            return await credentialsStore.RecordUseAsync(credentialId, use, cancellationToken).ConfigureAwait(false);
        }
        async Task<bool> IPasskeyStore.RenameAsync(string userId, string credentialId, string name, CancellationToken cancellationToken)
        {
            await HitAsync("passkey_store.rename", cancellationToken).ConfigureAwait(false);
            return await credentialsStore.RenameAsync(userId, credentialId, name, cancellationToken).ConfigureAwait(false);
        }
        async Task<bool> IPasskeyStore.RemoveAsync(string userId, string credentialId, CancellationToken cancellationToken)
        {
            await HitAsync("passkey_store.remove", cancellationToken).ConfigureAwait(false);
            return await credentialsStore.RemoveAsync(userId, credentialId, cancellationToken).ConfigureAwait(false);
        }
        async Task IPasskeyChallengeStore.PutAsync(string ceremonyId, PasskeyChallenge challenge, CancellationToken cancellationToken)
        {
            await HitAsync("challenge_store.put", cancellationToken).ConfigureAwait(false);
            await pendingPasskeys.PutAsync(ceremonyId, challenge, cancellationToken).ConfigureAwait(false);
        }
        async Task<PasskeyChallenge?> IPasskeyChallengeStore.TakeAsync(string ceremonyId, CancellationToken cancellationToken)
        {
            await HitAsync("challenge_store.take", cancellationToken).ConfigureAwait(false);
            return await pendingPasskeys.TakeAsync(ceremonyId, cancellationToken).ConfigureAwait(false);
        }
    }
}
