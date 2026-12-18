using System.Text.Json.Nodes;
using Udibo.OAuth2.Identity;
internal sealed partial class IdentityControl
{
    private sealed partial class State : IOtpStore
    {
        private readonly MemoryOtpStore codesStore = new();
        private async Task SendCodeAsync(CodeDeliveryMessage message, CancellationToken ct)
        {
            await HitAsync("delivery.send", ct).ConfigureAwait(false);
            capture.Value!.Outbox.Add(new JsonObject { ["kind"] = "sign_in_code", ["to"] = message.To, ["user_id"] = message.Subject, ["code"] = message.Code.Expose(), ["expires_at_ms"] = message.ExpiresAt.ToUnixTimeMilliseconds() });
        }
        public async Task CreateAsync(OtpRecord record, CancellationToken cancellationToken = default)
        {
            await HitAsync("otp_store.create", cancellationToken).ConfigureAwait(false);
            await codesStore.CreateAsync(record, cancellationToken).ConfigureAwait(false);
        }
        public async Task<OtpRecord?> FindActiveAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default)
        {
            await HitAsync("otp_store.find_active", cancellationToken).ConfigureAwait(false);
            return await codesStore.FindActiveAsync(email, purpose, cancellationToken).ConfigureAwait(false);
        }
        public async Task<bool> ConsumeAsync(string id, string? subject, CancellationToken cancellationToken = default)
        {
            await HitAsync("otp_store.consume", cancellationToken).ConfigureAwait(false);
            return await codesStore.ConsumeAsync(id, subject, cancellationToken).ConfigureAwait(false);
        }
        public async Task<int> RecordAttemptAsync(string id, CancellationToken cancellationToken = default)
        {
            await HitAsync("otp_store.record_attempt", cancellationToken).ConfigureAwait(false);
            return await codesStore.RecordAttemptAsync(id, cancellationToken).ConfigureAwait(false);
        }
        public async Task InvalidateByIdAsync(string id, CancellationToken cancellationToken = default)
        {
            await HitAsync("otp_store.invalidate_by_id", cancellationToken).ConfigureAwait(false);
            await codesStore.InvalidateByIdAsync(id, cancellationToken).ConfigureAwait(false);
        }
        public async Task InvalidateAsync(string email, TokenPurpose purpose, CancellationToken cancellationToken = default)
        {
            await HitAsync("otp_store.invalidate", cancellationToken).ConfigureAwait(false);
            await codesStore.InvalidateAsync(email, purpose, cancellationToken).ConfigureAwait(false);
        }
    }
}
