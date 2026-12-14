using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;

namespace Udibo.OAuth2.Tests;

public sealed partial class AccountCases
{
    // Like the Python locking fixture, hold one row while the transaction
    // awaits the test barrier. The memory store commits synchronously.
    private sealed class LockingStore(MemoryTokenStore<TestClient, TestUser> store, ClaimBarrier barrier,
        MemoryAuthorizationCodeService<TestClient, TestUser>? codes = null,
        MemoryDeviceAuthorizationService<TestClient, TestUser>? devices = null) :
        IAuthorizationCodeTokenStore<TestClient, TestUser>, IDeviceCodeTokenStore<TestClient, TestUser>, IRefreshTokenStore<TestClient, TestUser>
    {
        private readonly Lock gate = new();
        private readonly Dictionary<string, Task> rows = new(StringComparer.Ordinal);

        private async Task<T> ExclusiveAsync<T>(string key, Func<Task<T>> action, CancellationToken ct)
        {
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task previous;
            lock (gate)
            {
                previous = rows.GetValueOrDefault(key, Task.CompletedTask);
                rows[key] = done.Task;
            }
            try
            {
                await previous.ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                return await action().ConfigureAwait(false);
            }
            finally { done.SetResult(); }
        }
        public Task<Token<TestClient, TestUser>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default) => store.GetTokenAsync(accessToken, cancellationToken);
        public Task<RefreshToken<TestClient, TestUser>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default) => store.GetRefreshTokenAsync(refreshToken, cancellationToken);
        public Task<RefreshToken<TestClient, TestUser>?> GetRevokedRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default) => store.GetRevokedRefreshTokenAsync(refreshToken, cancellationToken);
        public Task<Token<TestClient, TestUser>> SaveAsync(Token<TestClient, TestUser> token, CancellationToken cancellationToken = default) => store.SaveAsync(token, cancellationToken);
        public Task<RefreshToken<TestClient, TestUser>> SaveRefreshTokenAsync(RefreshToken<TestClient, TestUser> token, CancellationToken cancellationToken = default) => store.SaveRefreshTokenAsync(token, cancellationToken);
        public Task<bool> RevokeAsync(string value, TokenTypeHint tokenType, CancellationToken cancellationToken = default) => store.RevokeAsync(value, tokenType, cancellationToken);
        public Task<bool> RevokeFamilyAsync(string familyId, CancellationToken cancellationToken = default) => store.RevokeFamilyAsync(familyId, cancellationToken);
        public Task<bool> RevokeByUserAsync(string userId, CancellationToken cancellationToken = default) => store.RevokeByUserAsync(userId, cancellationToken);
        public Task<bool> RevokeCodeAsync(string code, TestClient? client, string? codeVerifierHash, CancellationToken cancellationToken = default) => ExclusiveAsync(code, () => store.RevokeCodeAsync(code, client, codeVerifierHash, cancellationToken), cancellationToken);
        public async Task<RefreshToken<TestClient, TestUser>?> RotateAsync(RefreshToken<TestClient, TestUser> current, RefreshToken<TestClient, TestUser> successor, CancellationToken cancellationToken = default)
        {
            await barrier.BeforeRotationAsync(cancellationToken).ConfigureAwait(false);
            return await ExclusiveAsync(current.Credential.Expose(), async () =>
        {
            if (await store.GetRefreshTokenAsync(current.Credential.Expose(), cancellationToken).ConfigureAwait(false) != null)
                await barrier.AfterClaimAsync(cancellationToken).ConfigureAwait(false);
            return await store.RotateAsync(current, successor, cancellationToken).ConfigureAwait(false);
        }, cancellationToken).ConfigureAwait(false);
        }
        public Task<bool> HasLiveRefreshTokenAsync(string familyId, CancellationToken cancellationToken = default) => store.HasLiveRefreshTokenAsync(familyId, cancellationToken);
        public Task<bool> IsWithinReplayGraceAsync(RefreshToken<TestClient, TestUser> tombstone, TimeSpan grace, CancellationToken cancellationToken = default) => store.IsWithinReplayGraceAsync(tombstone, grace, cancellationToken);
        public Task<CodeExchangeOutcome<TestClient, TestUser>> ExchangeCodeAsync(string code, AuthorizationCode<TestClient, TestUser> authorizationCode, IssuedToken<TestClient, TestUser> token, CancellationToken cancellationToken = default) => ExclusiveAsync(code, async () =>
        {
            if (await codes!.GetAsync(code, cancellationToken).ConfigureAwait(false) != null)
                await barrier.AfterClaimAsync(cancellationToken).ConfigureAwait(false);
            return await store.ExchangeCodeAsync(code, authorizationCode, token, cancellationToken).ConfigureAwait(false);
        }, cancellationToken);
        public Task<CodeExchangeOutcome<TestClient, TestUser>> ExchangeDeviceCodeAsync(string deviceCode, DeviceAuthorization<TestClient, TestUser> authorization, IssuedToken<TestClient, TestUser> token, CancellationToken cancellationToken = default) => ExclusiveAsync(deviceCode, async () =>
        {
            if (await devices!.GetByDeviceCodeAsync(deviceCode, cancellationToken).ConfigureAwait(false) != null)
                await barrier.AfterClaimAsync(cancellationToken).ConfigureAwait(false);
            return await store.ExchangeDeviceCodeAsync(deviceCode, authorization, token, cancellationToken).ConfigureAwait(false);
        }, cancellationToken);
    }
}
