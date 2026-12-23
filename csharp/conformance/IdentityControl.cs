using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;

internal sealed partial class IdentityControl
{
    private static readonly Dictionary<string, string[]> Operations = new(StringComparer.Ordinal)
    {
        ["passkeys.start_registration"] = ["user_id", "name", "display_name"],
        ["passkeys.finish_registration"] = ["ceremony_id", "user_id", "response", "name"],
        ["passkeys.start_authentication"] = ["user_id"],
        ["passkeys.finish_authentication"] = ["ceremony_id", "response", "user_id"],
        ["passkeys.list"] = ["user_id"],
        ["passkeys.rename"] = ["user_id", "credential_id", "name"],
        ["passkeys.remove"] = ["user_id", "credential_id"],
        ["external.start"] = ["redirect_uri", "scopes", "prompt"],
        ["external.finish"] = ["params", "transient"],
        ["external.alter_transient"] = ["transient", "set"],
        ["mfa_store.activate"] = ["user", "secret", "step"],
        ["mfa.start_enrollment"] = ["user", "issuer", "account_name"],
        ["mfa.confirm_enrollment"] = ["user", "code"],
        ["mfa.verify"] = ["user", "code", "method"],
        ["mfa.regenerate_recovery_codes"] = ["user"],
        ["mfa.disable"] = ["user"],
        ["mfa.status"] = ["user"],
        ["request_sign_in_code"] = ["email"],
        ["verify_sign_in_code"] = ["email", "code"],
        ["request_password_reset"] = ["email"],
        ["reset_password"] = ["token", "password"],
        ["request_email_verification"] = ["user", "email"],
        ["verify_email"] = ["token", "session_user"],
        ["request_account_unlock"] = ["user", "email"],
        ["unlock_account"] = ["token"],
        ["request_sign_in_link"] = ["email", "binding"],
        ["consume_sign_in_link"] = ["token", "nonce", "require_binding"],
        ["sign_in"] = ["identifier", "password"],
        ["sign_up"] = ["login", "email", "password"],
        ["reset_sign_in_throttle"] = ["identifier"],
        ["users.import"] = ["login", "email", "legacy"],
        ["users.seed"] = ["login", "email"],
        ["users.get"] = ["id"],
        ["lockout.reserve"] = ["user"],
        ["lockout.status"] = ["user"],
        ["lockout.reset"] = ["user"],
        ["lockout.release"] = ["user"],
        ["lockout_store.increment"] = ["user", "at_ms"],
        ["lockout_store.get"] = ["user", "at_ms"],
        ["lockout_store.size"] = [],
        ["rate.check"] = ["key"],
        ["rate.reset"] = ["key"],
        ["rate_store.increment"] = ["key", "window_ms", "at_ms"],
        ["rate_store.size"] = []
    };
    private static readonly string[] Points = ["passkey_store.list", "passkey_store.find", "passkey_store.add", "passkey_store.record_use", "passkey_store.rename", "passkey_store.remove", "challenge_store.put", "challenge_store.take", "mfa_store.confirm", "mfa_store.rotate_recovery", "mfa_store.advance", "mfa_store.spend_recovery", "mfa_store.disable", "mfa_store.get", "otp_store.create", "otp_store.find_active", "otp_store.record_attempt", "otp_store.consume", "otp_store.invalidate_by_id", "otp_store.invalidate", "delivery.send", "token_store.save", "token_store.replace_pending", "token_store.get", "token_store.mark_consumed", "token_store.delete_by_subject", "users.find_by_email", "users.email_of", "users.mark_email_verified", "users.set_credential", "users.reset_credential", "users.get_legacy_credential", "users.clear_legacy_credential", "users.create", "users.get_credential", "users.find_by_identifier", "users.replace_credential", "lockout_store.get", "lockout_store.increment", "lockout_store.lock", "lockout_store.release", "lockout_store.clear", "rate_store.increment", "rate_store.reset"];
    private static readonly Dictionary<string, IdentityErrorCode> Errors = Enum.GetValues<IdentityErrorCode>().ToDictionary(IdentityException.Name, StringComparer.Ordinal);
    private State? state;
    private static void Check(JsonObject obj, params string[] allowed)
    {
        foreach (var item in obj) if (!allowed.Contains(item.Key)) throw new FormatException("Unknown field " + item.Key);
    }
    private static JsonObject Object(JsonNode? value) => value as JsonObject ?? throw new FormatException("Expected object");
    private static JsonObject Settings(JsonObject obj, string key) => obj.TryGetPropertyValue(key, out var node) ? Object(node) : new();
    private static string Text(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : throw new FormatException("Expected string");
    private static long Number(JsonNode? node) => node is JsonValue value && value.TryGetValue<long>(out var number) ? number : throw new FormatException("Expected integer");
    private static bool Unlimited(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) && text == "unbounded";
    private static TimeSpan? Duration(JsonObject obj, string key) => !obj.ContainsKey(key) ? null : Unlimited(obj[key]) ? TimeSpan.MaxValue : TimeSpan.FromMilliseconds(Number(obj[key]));
    private static JsonArray Names(IEnumerable<string> values) => new(values.Select(x => (JsonNode?)JsonValue.Create(x)).ToArray());
    internal void Map(WebApplication app)
    {
        app.Lifetime.ApplicationStopped.Register(() => state?.Close());
        app.MapGet("/__conformance/info", async (HttpContext context) =>
        {
            var args = new JsonObject();
            foreach (var item in Operations) args[item.Key] = Names(item.Value);
            await ReplyAsync(context, 200, new() { ["language"] = "csharp", ["role"] = "identity", ["ops"] = Names(Operations.Keys), ["op_args"] = args, ["fault_points"] = Names(Points), ["error_codes"] = Names(Errors.Keys) }).ConfigureAwait(false);
        });
        app.MapMethods("/__conformance/identity/{command}", ["GET", "POST"], HandleAsync);
        app.MapPost("/__conformance/clock", HandleAsync);
    }
    private static Task ReplyAsync(HttpContext context, int status, JsonObject body)
    {
        context.Response.StatusCode = status;
        context.Response.ContentType = "application/json";
        return context.Response.WriteAsync(body.ToJsonString(), context.RequestAborted);
    }
    private async Task HandleAsync(HttpContext context)
    {
        var ct = context.RequestAborted;
        string command = context.Request.RouteValues["command"]?.ToString() ?? "clock";
        try
        {
            if (command == "reset") { state?.Close(); state = null; context.Response.StatusCode = 204; return; }
            if (command != "configure" && state == null) { await ReplyAsync(context, 503, new() { ["error"] = "not_seeded" }).ConfigureAwait(false); return; }
            if (context.Request.Method == "GET")
            {
                if (command != "faults") throw new FormatException();
                var fired = new JsonObject();
                foreach (var pair in state!.Faults) fired[pair.Key] = pair.Value.Fired;
                await ReplyAsync(context, 200, new() { ["fired"] = fired }).ConfigureAwait(false);
                return;
            }
            // The shared flood scenarios submit over 10,000 operations in one loopback batch.
            if (command == "batch" && context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>() is { IsReadOnly: false } limit)
                limit.MaxRequestBodySize = 4 * 1024 * 1024;
            var body = Object(await JsonNode.ParseAsync(context.Request.Body, documentOptions: new() { AllowDuplicateProperties = false }, cancellationToken: ct).ConfigureAwait(false));
            JsonObject answer;
            switch (command)
            {
                case "configure": state?.Close(); state = new(body); context.Response.StatusCode = 204; return;
                case "faults": state!.Arm(body); context.Response.StatusCode = 204; return;
                case "clock": state!.Move(body); answer = new() { ["now_ms"] = state.Now }; break;
                case "call": answer = await state!.AnswerAsync(Parse(body), false, ct).ConfigureAwait(false); break;
                case "parallel":
                case "batch":
                    Check(body, "calls");
                    var calls = (body["calls"] as JsonArray ?? throw new FormatException()).Select(x => Parse(Object(x))).ToArray();
                    JsonArray answers = new();
                    if (command == "parallel")
                    {
                        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        var tasks = calls.Select(async call => { await start.Task.ConfigureAwait(false); return await state!.AnswerAsync(call, true, ct).ConfigureAwait(false); }).ToArray();
                        start.SetResult();
                        foreach (var result in await Task.WhenAll(tasks).ConfigureAwait(false)) answers.Add(result);
                    }
                    else foreach (var call in calls) answers.Add(await state!.AnswerAsync(call, false, ct).ConfigureAwait(false));
                    answer = new() { ["answers"] = answers }; break;
                default: throw new FormatException();
            }
            await ReplyAsync(context, 200, answer).ConfigureAwait(false);
        }
        catch (KeyNotFoundException) { await ReplyAsync(context, 404, new() { ["error"] = "unknown_op" }).ConfigureAwait(false); }
        catch (Exception e) when (e is FormatException or JsonException or ArgumentException or InvalidOperationException or OverflowException)
        {
            await ReplyAsync(context, 400, new() { ["error"] = "invalid_request", ["error_description"] = "Unsupported identity control or argument." }).ConfigureAwait(false);
        }
    }
    private sealed record Call(string Op, JsonObject Args);
    private static Call Parse(JsonObject item, string key = "op")
    {
        Check(item, key, "args");
        var op = Text(item[key]);
        if (!Operations.TryGetValue(op, out var names)) throw new KeyNotFoundException();
        var args = Settings(item, "args");
        Check(args, names);
        foreach (var name in names)
        {
            if (!args.ContainsKey(name)) throw new FormatException();
            if (name == "response" || (name == "display_name" || name == "name" && op == "passkeys.finish_registration" || name == "user_id" && op.EndsWith("_authentication", StringComparison.Ordinal)) && args[name] is null) continue;
            if (name is "set" or "params") { _ = Object(args[name]); continue; }
            if (name == "scopes") { _ = ReadScopes(args[name]); continue; }
            if (name is "prompt" or "method" or "session_user" or "nonce" or "binding" && args[name] is null) continue;
            if (name == "require_binding") _ = args[name]?.GetValue<bool>() ?? throw new FormatException();
            else if (name is "step" or "at_ms" or "window_ms") _ = Number(args[name]);
            else _ = Text(args[name]);
        }
        return new(op, args);
    }
    private sealed class Fault(JsonObject spec)
    {
        internal readonly JsonObject Spec = spec;
        internal int Hits;
        internal int Fired;
        internal readonly AsyncLocal<bool> Active = new();
    }
    private sealed partial class State : ILockoutStore, IRateLimitStore
    {
        private readonly ManualClock clock = new(DateTimeOffset.FromUnixTimeMilliseconds(1000000000000));
        private readonly MemoryLockoutStore store;
        private readonly MemoryRateLimitStore rates = new();
        private readonly DefaultRateLimiter limiter;
        private readonly DefaultAccountLockout policy;
        private readonly AsyncLocal<JsonArray?> before = new();
        internal Dictionary<string, Fault> Faults { get; private set; } = new();
        internal long Now => clock.GetUtcNow().ToUnixTimeMilliseconds();
        internal State(JsonObject config)
        {
            Check(config, "passkeys", "external", "mfa", "mail", "legacy", "log_only", "rate_limits", "resolver", "failed_sign_in_floor_ms", "lockout", "faults", "password", "rate_limit");
            var rate = Settings(config, "rate_limit");
            Check(rate, "limit", "window_ms");
            limiter = new(this, clock, (int?)rate["limit"] ?? 10, Duration(rate, "window_ms"));
            passwords = new((int?)config["password"]?["iterations"] ?? PasswordIdentityService.DefaultIterations);
            if (config["password"] != null)
            {
                var password = Object(config["password"]);
                Check(password, "iterations");
                _ = Number(password["iterations"]);
            }
            var settings = Settings(config, "lockout");
            Check(settings, "max_attempts", "lock_duration_ms", "store");
            var memory = Settings(settings, "store");
            Check(memory, "ttl_ms", "max_entries");
            store = new(clock, Duration(memory, "ttl_ms"), Unlimited(memory["max_entries"]) ? int.MaxValue : (int?)memory["max_entries"] ?? 10000);
            policy = new(this, clock, (int?)settings["max_attempts"] ?? 10, Duration(settings, "lock_duration_ms"));
            service = CreateService(config);
            mfa = CreateMfa(Settings(config, "mfa"));
            pendingPasskeys = new(clock);
            if (config.ContainsKey("passkeys")) ConfigurePasskeys(Settings(config, "passkeys"));
            Arm(Settings(config, "faults"));
            if (config.ContainsKey("external")) ConfigureExternal(Settings(config, "external"));
        }
        internal void Move(JsonObject spec, bool validate = false)
        {
            Check(spec, "set_ms", "advance_ms");
            if (spec.Count != 1) throw new FormatException();
            if (spec.ContainsKey("set_ms"))
            {
                var instant = DateTimeOffset.FromUnixTimeMilliseconds(Number(spec["set_ms"]));
                if (!validate) clock.Set(instant);
            }
            else
            {
                var amount = Number(spec["advance_ms"]);
                if (amount <= 0) throw new FormatException();
                if (!validate) clock.Advance(TimeSpan.FromMilliseconds(amount));
            }
        }
        internal void Arm(JsonObject faults)
        {
            Check(faults, Points);
            var pending = new Dictionary<string, Fault>();
            foreach (var pair in faults)
            {
                var spec = Object(pair.Value);
                Check(spec, "after", "times", "plain", "refuse", "before", "optional", "error");
                if (spec.ContainsKey("error") && !Errors.ContainsKey(Text(spec["error"]))) throw new FormatException();
                if (spec.ContainsKey("refuse") && pair.Key != "lockout_store.lock") throw new FormatException();
                foreach (var key in new[] { "plain", "refuse", "optional" }) if (spec.ContainsKey(key)) _ = (bool)spec[key]!;
                if ((int?)spec["after"] < 0 || (int?)spec["times"] <= 0) throw new FormatException();
                if (spec.ContainsKey("before"))
                    foreach (var step in spec["before"] as JsonArray ?? throw new FormatException())
                    {
                        var data = Object(step);
                        if (data.ContainsKey("clock")) { Check(data, "clock"); Move(Object(data["clock"]), true); }
                        else try { _ = Parse(data, "call"); } catch (KeyNotFoundException) { throw new FormatException(); }
                    }
                pending.Add(pair.Key, new(spec));
            }
            Faults = pending;
        }

        private async Task<bool> HitAsync(string point, CancellationToken ct)
        {
            if (!Faults.TryGetValue(point, out var fault) || fault.Active.Value) return false;
            var spec = fault.Spec;
            var n = Interlocked.Increment(ref fault.Hits) - 1 - ((int?)spec["after"] ?? 0);
            if (n < 0 || n >= ((int?)spec["times"] ?? int.MaxValue)) return false;
            Interlocked.Increment(ref fault.Fired);
            fault.Active.Value = true;
            try
            {
                if (spec["before"] is JsonArray steps) foreach (var item in steps)
                {
                    var step = Object(item);
                    if (step["clock"] != null) Move(Object(step["clock"]));
                    else
                    {
                        var nested = Parse(step, "call");
                        var result = await AnswerAsync(nested, false, ct).ConfigureAwait(false);
                        result["op"] = nested.Op;
                        before.Value!.Add(result);
                    }
                }
                if ((bool?)spec["plain"] == true) throw new IOException();
                if (spec["error"] is { } name)
                {
                    var code = Errors[Text(name)];
                    throw new IdentityException(code, code == IdentityErrorCode.RateLimited ? TimeSpan.FromSeconds(1) : null);
                }
                return (bool?)spec["refuse"] == true;
            }
            finally { fault.Active.Value = false; }
        }
        internal async Task<JsonObject> AnswerAsync(Call call, bool parallel, CancellationToken ct)
        {
            var answer = new JsonObject();
            before.Value = new();
            capture.Value = new();
            try { answer["ok"] = await ExecuteAsync(call, ct).ConfigureAwait(false); }
            catch (ExternalAuthException error) { answer["error"] = new JsonObject { ["code"] = JsonNamingPolicy.SnakeCaseLower.ConvertName(error.Code.ToString()), ["message"] = error.Message }; }
            catch (IdentityException error)
            {
                var fields = new JsonObject { ["code"] = error.WireCode, ["status"] = error.Status };
                if (error.RetryAfter is { } delay) fields["retry_after_ms"] = (long)Math.Ceiling(delay.TotalMilliseconds);
                answer["error"] = fields;
            }
            catch (Exception error) when (error is IOException or InvalidOperationException) { answer["error"] = new JsonObject { ["code"] = "unexpected" }; }
            if (!parallel) { answer["events"] = capture.Value.Events; answer["outbox"] = capture.Value.Outbox; }
            if (unmapped.Count > 0) answer["unmapped"] = Names(unmapped);
            answer["before_answers"] = before.Value;
            answer["waited_ms"] = capture.Value.Waited;
            answer["now_ms"] = Now;
            return answer;
        }

        private async Task<JsonObject?> ExecuteAsync(Call call, CancellationToken ct)
        {
            var user = (string?)call.Args["user"] ?? "";
            if (call.Op.StartsWith("passkeys.", StringComparison.Ordinal)) return await ExecutePasskeysAsync(call, ct).ConfigureAwait(false);
            if (call.Op.StartsWith("external.", StringComparison.Ordinal)) return await ExternalAsync(call, ct).ConfigureAwait(false);
            if (call.Op.StartsWith("mfa", StringComparison.Ordinal)) return await ExecuteMfaAsync(call, user, ct).ConfigureAwait(false);
            switch (call.Op)
            {
                case "request_sign_in_code":
                    await service.RequestSignInCodeAsync(Text(call.Args["email"]), ct).ConfigureAwait(false);
                    return new();
                case "verify_sign_in_code":
                    var owner = await service.VerifySignInCodeAsync(Text(call.Args["email"]), new(Text(call.Args["code"])), ct).ConfigureAwait(false);
                    return owner == null ? new() { ["status"] = "invalid" } : new() { ["status"] = "success", ["user_id"] = owner };
                case "request_password_reset":
                case "reset_password":
                case "request_email_verification":
                case "verify_email":
                case "request_account_unlock":
                case "unlock_account":
                case "request_sign_in_link":
                case "consume_sign_in_link":
                    return await MailAsync(call, ct).ConfigureAwait(false);
                case "sign_up":
                case "sign_in":
                case "reset_sign_in_throttle":
                case "users.import":
                case "users.seed":
                case "users.get": return await AccountAsync(call, ct).ConfigureAwait(false);
                case "rate.check":
                    var decision = await limiter.CheckAsync(Text(call.Args["key"]), ct).ConfigureAwait(false);
                    return new() { ["allowed"] = decision.Allowed, ["remaining"] = decision.Remaining, ["reset_at_ms"] = decision.ResetAt.ToUnixTimeMilliseconds(), ["retry_after_ms"] = (long)decision.RetryAfter.TotalMilliseconds };
                case "rate.reset": await limiter.ResetAsync(Text(call.Args["key"]), ct).ConfigureAwait(false); return new();
                case "rate_store.size": return new() { ["size"] = rates.Count };
                case "rate_store.increment":
                    var bucket = await IncrementAsync(Text(call.Args["key"]), TimeSpan.FromMilliseconds(Number(call.Args["window_ms"])), DateTimeOffset.FromUnixTimeMilliseconds(Number(call.Args["at_ms"])), ct).ConfigureAwait(false);
                    return new() { ["count"] = bucket.Count, ["reset_at_ms"] = bucket.ResetAt.ToUnixTimeMilliseconds() };
                case "lockout.reserve":
                case "lockout.status":
                    var status = call.Op == "lockout.status" ? await policy.StatusAsync(user, ct).ConfigureAwait(false) : await policy.ReserveAttemptAsync(user, ct).ConfigureAwait(false);
                    var result = new JsonObject { ["locked"] = status.Locked, ["locked_until_ms"] = status.LockedUntil?.ToUnixTimeMilliseconds(), ["failures"] = status.Failures };
                    if (call.Op == "lockout.reserve") result["just_locked"] = status.JustLocked;
                    return result;
                case "lockout.reset": await policy.ResetAsync(user, ct).ConfigureAwait(false); return new();
                case "lockout.release": await policy.ReleaseAttemptAsync(user, ct).ConfigureAwait(false); return new();
                case "lockout_store.size": return new() { ["size"] = store.Count };
                case "lockout_store.get":
                case "lockout_store.increment":
                    var now = DateTimeOffset.FromUnixTimeMilliseconds(Number(call.Args["at_ms"]));
                    var record = call.Op == "lockout_store.get" ? await GetAsync(user, now, ct).ConfigureAwait(false) : await IncrementAsync(user, now, ct).ConfigureAwait(false);
                    return record == null ? null : new() { ["failures"] = record.Failures, ["locked_until_ms"] = record.LockedUntil?.ToUnixTimeMilliseconds() };
                default: throw new KeyNotFoundException();
            }
        }
        public async Task<RateLimitCounter> IncrementAsync(string key, TimeSpan window, DateTimeOffset now, CancellationToken cancellationToken = default)
        {
            await HitAsync("rate_store.increment", cancellationToken).ConfigureAwait(false);
            return await rates.IncrementAsync(key, window, now, cancellationToken).ConfigureAwait(false);
        }
        public async Task ResetAsync(string key, CancellationToken cancellationToken = default)
        {
            await HitAsync("rate_store.reset", cancellationToken).ConfigureAwait(false);
            await rates.ResetAsync(key, cancellationToken).ConfigureAwait(false);
        }
        public async Task<LockoutRecord?> GetAsync(string userId, DateTimeOffset now, CancellationToken cancellationToken = default)
        {
            await HitAsync("lockout_store.get", cancellationToken).ConfigureAwait(false);
            return await store.GetAsync(userId, now, cancellationToken).ConfigureAwait(false);
        }
        public async Task<LockoutRecord> IncrementAsync(string userId, DateTimeOffset now, CancellationToken cancellationToken = default)
        {
            await HitAsync("lockout_store.increment", cancellationToken).ConfigureAwait(false);
            return await store.IncrementAsync(userId, now, cancellationToken).ConfigureAwait(false);
        }
        public async Task<DateTimeOffset?> LockAsync(string userId, int failures, DateTimeOffset lockedUntil, DateTimeOffset now, CancellationToken cancellationToken = default)
        {
            if (await HitAsync("lockout_store.lock", cancellationToken).ConfigureAwait(false)) return null;
            return await store.LockAsync(userId, failures, lockedUntil, now, cancellationToken).ConfigureAwait(false);
        }
        public Task SetAsync(string userId, LockoutRecord record, CancellationToken cancellationToken = default) => store.SetAsync(userId, record, cancellationToken);
        public async Task ReleaseAsync(string userId, int maxAttempts, DateTimeOffset now, CancellationToken cancellationToken = default)
        {
            await HitAsync("lockout_store.release", cancellationToken).ConfigureAwait(false);
            await store.ReleaseAsync(userId, maxAttempts, now, cancellationToken).ConfigureAwait(false);
        }
        public async Task ClearAsync(string userId, CancellationToken cancellationToken = default)
        {
            await HitAsync("lockout_store.clear", cancellationToken).ConfigureAwait(false);
            await store.ClearAsync(userId, cancellationToken).ConfigureAwait(false);
        }
    }
}
