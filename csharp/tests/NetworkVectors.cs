using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class NetworkVectors
{
    private static JsonElement.ArrayEnumerator Cases(string file) =>
        JsonElement.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", file))).GetProperty("cases").EnumerateArray();

    [Fact]
    public void Resources()
    {
        var cases = Cases("resource-indicator.json");
        Assert.NotEmpty(cases);
        foreach (var row in cases)
        {
            string value = row.GetProperty("value").GetString()!;
            if (row.GetProperty("valid").GetBoolean()) Assert.Equal(value, ResourceIndicator.Parse(value));
            else Assert.Equal(ErrorCode.InvalidTarget, Assert.Throws<OAuth2Exception>(() => ResourceIndicator.Parse(value)).Code);
        }
    }

    [Fact]
    public void Addresses()
    {
        var cases = Cases("private-address.json");
        Assert.NotEmpty(cases);
        foreach (var row in cases)
        {
            var address = IPAddress.Parse(row.GetProperty("address").GetString()!);
            var uri = new Uri(row.GetProperty("url").GetString()!);
            Assert.Equal(address, IPAddress.Parse(uri.IdnHost.TrimEnd('.')));
            Assert.Equal(row.GetProperty("public").GetBoolean(), PublicNetwork.IsPublic(address));
        }
    }

    [Fact]
    public async Task TransportAsync()
    {
        using var handler = PublicNetwork.CreateHandler();
        using var client = new HttpClient(handler, disposeHandler: false);
        var ct = TestContext.Current.CancellationToken;
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri("http://localhost/"), ct));
        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(new Uri("http://127.0.0.1/"), ct));
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("https://localhost/")) { Version = HttpVersion.Version30 };
        await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, ct));
        using var sync = new HttpRequestMessage(HttpMethod.Get, new Uri("https://localhost/"));
        Assert.Throws<NotSupportedException>(() => client.Send(sync, ct));
    }

    [Fact]
    public async Task SocketOwnershipAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var stream = await PublicNetwork.DialAsync((IPEndPoint)listener.LocalEndpoint, ct);
        using var peer = await listener.AcceptTcpClientAsync(ct);
        Assert.True(stream.CanWrite);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => PublicNetwork.DialAsync((IPEndPoint)listener.LocalEndpoint, cancelled.Token));
    }

    [Fact]
    public async Task AddressSelectionAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var first = IPAddress.Parse("8.8.8.8");
        var second = IPAddress.Parse("8.8.4.4");
        var attempts = new List<IPEndPoint>();
        Task<Stream> Dial(IPEndPoint endpoint, CancellationToken token)
        {
            attempts.Add(endpoint);
            return endpoint.Address.Equals(first) ? throw new SocketException() : Task.FromResult(Stream.Null);
        }
        await Assert.ThrowsAsync<HttpRequestException>(() => PublicNetwork.ConnectAsync([first, IPAddress.Loopback], 443, Dial, ct));
        Assert.Empty(attempts);
        using var stream = await PublicNetwork.ConnectAsync([first, second], 443, Dial, ct);
        Assert.Equal([new IPEndPoint(first, 443), new IPEndPoint(second, 443)], attempts);
        await Assert.ThrowsAsync<HttpRequestException>(() => PublicNetwork.ConnectAsync([first], 443, Dial, ct));
    }
}
