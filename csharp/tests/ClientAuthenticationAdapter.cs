using Xunit;
namespace Udibo.OAuth2.Tests;

public sealed class ClientAuthenticationAdapter
{
    private sealed class Client(string id) : IClient
    {
        public string Id => id == "broken" ? throw new OAuth2Exception(ErrorCode.InvalidGrant) : id;
    }
    private interface IUserType : IUser { }
    private sealed class Clients : IClientService<Client, IUserType>
    {
        internal Exception? Failure;
        internal int Calls;
        public Task<Client?> GetAuthenticatedAsync(string id, string? secret, CancellationToken cancellationToken = default)
        {
            Calls++;
            if (Failure != null) throw Failure;
            return Task.FromResult<Client?>(secret == "secret" || (id == "public" && string.IsNullOrEmpty(secret)) ? new(id) : null);
        }
        public Task<Client?> GetAsync(string id, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<IUserType?> GetUserAsync(Client client, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
    [Fact]
    public async Task HttpHeaderCollectionsAndServiceBoundaryAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var request = new HttpRequestMessage();
        var clients = new Clients();
        request.Headers.TryAddWithoutValidation("Authorization", new BasicAuth("client", new("secret")).Encode().Expose());
        ClientCredentials Parse(string form) => ClientCredentials.Extract(request, ProtocolText.DecodeForm(System.Text.Encoding.UTF8.GetBytes(form)));
        var basic = Parse("client_id=client");
        Assert.Equal(ClientAuthenticationMethod.ClientSecretBasic, (await basic.AuthenticateAsync(clients, cancellationToken: ct)).Method);
        Assert.Throws<OAuth2Exception>(() => Parse("client_id=other"));
        Assert.Throws<OAuth2Exception>(() => Parse("client_assertion_type=other"));
        request.Headers.TryAddWithoutValidation("Authorization", "Basic invalid");
        Assert.Throws<OAuth2Exception>(() => Parse(""));
        request.Headers.Remove("Authorization");
        Assert.Throws<OAuth2Exception>(() => Parse("client_id=client&client_id=public"));
        Assert.Throws<OAuth2Exception>(() => Parse("client_id=client&client_secret=%5BREDACTED%5D"));
        var identified = Parse("client_id=public&client_secret=");
        await Assert.ThrowsAsync<OAuth2Exception>(() => identified.AuthenticateAsync(clients, cancellationToken: ct));
        Assert.Equal(1, clients.Calls);
        Assert.Equal(ClientAuthenticationMethod.None, (await identified.AuthenticateAsync(clients, false, ct)).Method);
        var posted = Parse("client_id=client&client_secret=secret");
        Assert.Equal(ClientAuthenticationMethod.ClientSecretPost, (await posted.AuthenticateAsync(clients, cancellationToken: ct)).Method);
        var broken = Parse("client_id=broken&client_secret=secret");
        Assert.Equal(ErrorCode.InvalidClient, (await Assert.ThrowsAsync<OAuth2Exception>(() => broken.AuthenticateAsync(clients, cancellationToken: ct))).Code);
        clients.Failure = new IOException("private");
        Assert.Equal(ErrorCode.ServerError, (await Assert.ThrowsAsync<OAuth2Exception>(() => posted.AuthenticateAsync(clients, cancellationToken: ct))).Code);
        using var canceled = CancellationTokenSource.CreateLinkedTokenSource(ct);
        await canceled.CancelAsync();
        await Assert.ThrowsAsync<OperationCanceledException>(() => posted.AuthenticateAsync(clients, cancellationToken: canceled.Token));
        clients.Failure = new OAuth2Exception(ErrorCode.InvalidGrant);
        var refusal = await Assert.ThrowsAsync<OAuth2Exception>(() => posted.AuthenticateAsync(clients, cancellationToken: ct));
        Assert.Equal(ErrorCode.InvalidClient, refusal.Code);
        clients.Failure = new OAuth2Exception(ErrorCode.TemporarilyUnavailable);
        var failed = await Assert.ThrowsAsync<OAuth2Exception>(() => posted.AuthenticateAsync(clients, cancellationToken: ct));
        Assert.Equal(ErrorCode.ServerError, failed.Code);
    }
}
