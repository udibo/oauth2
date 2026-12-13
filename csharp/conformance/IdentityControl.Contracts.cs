using Udibo.OAuth2;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing.Contracts;

[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1001", Justification = "The in-memory state has no resources. Only contract fixtures use its no-op teardown.")]
internal sealed partial class IdentityControl
{
    internal static IReadOnlyList<ContractCase> AccountCases() => IdentityUserContracts.Cases<Account>(_ => Task.FromResult<IIdentityUserFixture<Account>>(new State(new())), true);
    private sealed partial class State : IIdentityUserFixture<Account>
    {
        private ResetStep? failReset;
        private int nextSession;
        public IIdentityUserStore<Account> Store => this;
        public string UnknownUserId => "absent";
        public IdentityUserProfile MakeProfile(int sequence)
        {
            string name = $"person-{sequence}", email = $"{name}@example.invalid";
            return new(new() { ["login"] = name, ["email"] = email }, name, email);
        }
        public Task RemoveCredentialAsync(string userId, CancellationToken cancellationToken = default)
        {
            lock (accountGate) accounts[userId].Credential = null;
            return Task.CompletedTask;
        }
        public Task SetEmailAsync(string userId, string email, CancellationToken cancellationToken = default)
        {
            lock (accountGate) accounts[userId] = accounts[userId] with { Email = email, Verified = false };
            return Task.CompletedTask;
        }
        public Task<bool> IsEmailVerifiedAsync(string userId, CancellationToken cancellationToken = default)
        {
            lock (accountGate) return Task.FromResult(accounts[userId].Verified);
        }
        public Task SetLegacyCredentialAsync(string userId, Secret hash, CancellationToken cancellationToken = default)
        {
            lock (accountGate) accounts[userId].Legacy = hash;
            return Task.CompletedTask;
        }
        public Task<Secret> StartSessionAsync(string userId, CancellationToken cancellationToken = default)
        {
            lock (accountGate)
            {
                var handle = $"session-{++nextSession}";
                userSessions.Add(handle, userId);
                return Task.FromResult(new Secret(handle));
            }
        }
        public Task<bool> IsSessionLiveAsync(Secret handle, CancellationToken cancellationToken = default)
        {
            lock (accountGate) return Task.FromResult(userSessions.ContainsKey(handle.Expose()));
        }
        public Task FailNextResetAsync(ResetStep phase, CancellationToken cancellationToken = default)
        {
            lock (accountGate) failReset = phase;
            return Task.CompletedTask;
        }
        private void CheckReset(ResetStep step)
        {
            if (failReset != step) return;
            failReset = null;
            throw new IOException();
        }
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
