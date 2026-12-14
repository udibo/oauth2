namespace Udibo.OAuth2.Testing.Contracts
{
    /// <summary>Seeding operations for the shared tenant suite. Use an isolated test instance. The caller owns the fixture.</summary>
    /// <example><code>
    /// static HttpClient Connect(ITenantContractFixture fixture) =&gt; fixture.CreateHttpClient();
    /// </code></example>
    public interface ITenantContractFixture
    {
        /// <summary>Origin used for discovery and API requests.</summary>
        Uri Issuer { get; }
        /// <summary>Confidential first-party application used for interactive grants.</summary>
        FakeTenantClient Client { get; }
        /// <summary>Create a caller-owned transport confined to the fixture origin. Disable automatic redirects.</summary>
        HttpClient CreateHttpClient();
        /// <summary>Sign in through the code grant and optionally reuse the person's last browser session.</summary>
        Task<FakeTenantTokens> SignInAsync(string userId, string? organizationId = null, bool sameBrowser = false, CancellationToken cancellationToken = default);
        /// <summary>Seed a person with a profile and return the subject.</summary>
        Task<string> AddUserAsync(IEnumerable<string> permissions, string? email, bool emailVerified, bool password, CancellationToken cancellationToken = default);
        /// <summary>Link a sign-in method and return its identifier.</summary>
        Task<string> LinkAccountAsync(string userId, string provider, string? email, CancellationToken cancellationToken = default);
        /// <summary>Create an organization and return its identifier.</summary>
        Task<string> AddOrganizationAsync(CancellationToken cancellationToken = default);
        /// <summary>Grant the member tier with the supplied organization permissions.</summary>
        Task AddMemberAsync(string organizationId, string userId, IEnumerable<string> permissions, CancellationToken cancellationToken = default);
        /// <summary>End all membership tiers for the person.</summary>
        Task RemoveMemberAsync(string organizationId, string userId, CancellationToken cancellationToken = default);
        /// <summary>Remove a permission from the registry while preserving role definitions.</summary>
        Task DeregisterPermissionAsync(string key, CancellationToken cancellationToken = default);
        /// <summary>Define a role usable by organization managers.</summary>
        Task<string> AddRoleAsync(IEnumerable<string> permissions, CancellationToken cancellationToken = default);
        /// <summary>Register a machine application with an explicit scope ceiling.</summary>
        Task<FakeTenantClient> AddMachineClientAsync(IEnumerable<string> scopes, IEnumerable<string> permissions, bool confidential, CancellationToken cancellationToken = default);
        /// <summary>Grant resource permissions to a person or organization.</summary>
        Task GrantResourceAsync(CheckResource resource, string subjectId, IEnumerable<string> permissions, bool organization, CancellationToken cancellationToken = default);
    }
}
namespace Udibo.OAuth2.Testing
{
    using Contracts;
    public sealed partial class FakeTenant : ITenantContractFixture
    {
        Task<string> ITenantContractFixture.AddUserAsync(IEnumerable<string> permissions, string? email, bool emailVerified, bool password, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(AddUser(permissions, email: email, emailVerified: emailVerified, password: password));
        }
        Task<string> ITenantContractFixture.LinkAccountAsync(string userId, string provider, string? email, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(LinkAccount(userId, provider, email));
        }
        Task<string> ITenantContractFixture.AddOrganizationAsync(CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(AddOrganization());
        }
        Task ITenantContractFixture.AddMemberAsync(string organizationId, string userId, IEnumerable<string> permissions, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            AddMember(organizationId, userId, permissions);
            return Task.CompletedTask;
        }
        Task ITenantContractFixture.RemoveMemberAsync(string organizationId, string userId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RemoveMember(organizationId, userId);
            return Task.CompletedTask;
        }
        Task ITenantContractFixture.DeregisterPermissionAsync(string key, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            DeregisterPermission(key);
            return Task.CompletedTask;
        }
        Task<string> ITenantContractFixture.AddRoleAsync(IEnumerable<string> permissions, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(AddRole(permissions));
        }
        Task<FakeTenantClient> ITenantContractFixture.AddMachineClientAsync(IEnumerable<string> scopes, IEnumerable<string> permissions, bool confidential, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.FromResult(AddMachineClient(scopes, permissions, confidential));
        }
        Task ITenantContractFixture.GrantResourceAsync(CheckResource resource, string subjectId, IEnumerable<string> permissions, bool organization, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            GrantResource(resource, subjectId, permissions, organization);
            return Task.CompletedTask;
        }
    }
}
