using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Identity;

internal sealed partial class IdentityControl
{
    private sealed partial class State : ITokenFlowStore
    {
        private readonly MemoryTokenFlowStore links = new();
        private async Task DeliverAsync(DeliveryMessage message, CancellationToken ct)
        {
            await HitAsync("delivery.send", ct).ConfigureAwait(false);
            var kind = message.Purpose == TokenPurpose.SignIn ? "sign_in_link" : message.Purpose.Value.Replace('-', '_');
            var entry = new JsonObject { ["kind"] = kind, ["to"] = message.To, ["user_id"] = message.Subject, ["token"] = message.Token.Expose(), ["expires_at_ms"] = message.ExpiresAt.ToUnixTimeMilliseconds() };
            if (message.Purpose == TokenPurpose.SignIn) entry["binding"] = message.Binding;
            capture.Value!.Outbox.Add(entry);
        }
        private async Task<JsonObject> MailAsync(Call call, CancellationToken ct)
        {
            var args = call.Args;
            string Field(string name) => Text(args[name]);
            Secret Token() => new(Field("token"));
            LinkResult result;
            switch (call.Op)
            {
                case "request_password_reset": await service.RequestPasswordResetAsync(Field("email"), ct).ConfigureAwait(false); return new();
                case "reset_password": return new() { ["user_id"] = await service.ResetPasswordAsync(Token(), new(Field("password")), ct).ConfigureAwait(false) };
                case "request_email_verification": await service.RequestEmailVerificationAsync(Field("user"), Field("email"), ct).ConfigureAwait(false); return new();
                case "verify_email": result = await service.VerifyEmailAsync(Token(), (string?)args["session_user"], ct).ConfigureAwait(false); break;
                case "request_account_unlock": await service.RequestAccountUnlockAsync(Field("user"), Field("email"), ct).ConfigureAwait(false); return new();
                case "unlock_account": result = await service.UnlockAccountAsync(Token(), ct).ConfigureAwait(false); break;
                case "request_sign_in_link": await service.RequestSignInLinkAsync(Field("email"), (string?)args["binding"], cancellationToken: ct).ConfigureAwait(false); return new();
                default: result = await service.ConsumeSignInLinkAsync(Token(), args["nonce"] is null ? null : new Secret(Field("nonce")), (bool)args["require_binding"]!, ct).ConfigureAwait(false); break;
            }
            var reply = new JsonObject { ["status"] = System.Text.Json.JsonNamingPolicy.KebabCaseLower.ConvertName(result.Status.ToString()) };
            if (result.UserId != null) reply["user_id"] = result.UserId;
            if (result.Email != null) reply["email"] = result.Email;
            return reply;
        }
        public async Task SaveAsync(TokenFlowRecord record, CancellationToken cancellationToken = default)
        {
            await HitAsync("token_store.save", cancellationToken).ConfigureAwait(false);
            await links.SaveAsync(record, cancellationToken).ConfigureAwait(false);
        }
        public async Task ReplacePendingAsync(TokenFlowRecord record, CancellationToken cancellationToken = default)
        {
            await HitAsync("token_store.replace_pending", cancellationToken).ConfigureAwait(false);
            await links.ReplacePendingAsync(record, cancellationToken).ConfigureAwait(false);
        }
        async Task<TokenFlowRecord?> ITokenFlowStore.GetAsync(string tokenHash, CancellationToken cancellationToken)
        {
            await HitAsync("token_store.get", cancellationToken).ConfigureAwait(false);
            return await links.GetAsync(tokenHash, cancellationToken).ConfigureAwait(false);
        }
        public async Task<bool> MarkConsumedAsync(string tokenHash, DateTimeOffset consumedAt, CancellationToken cancellationToken = default)
        {
            await HitAsync("token_store.mark_consumed", cancellationToken).ConfigureAwait(false);
            return await links.MarkConsumedAsync(tokenHash, consumedAt, cancellationToken).ConfigureAwait(false);
        }
        public async Task DeleteBySubjectAsync(TokenPurpose purpose, string subject, CancellationToken cancellationToken = default)
        {
            await HitAsync("token_store.delete_by_subject", cancellationToken).ConfigureAwait(false);
            await links.DeleteBySubjectAsync(purpose, subject, cancellationToken).ConfigureAwait(false);
        }
    }
}
