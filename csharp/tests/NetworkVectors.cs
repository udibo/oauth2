using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class NetworkVectors
{
    private static JsonElement.ArrayEnumerator Cases(string file) =>
        JsonElement.Parse(Replay.Load("vectors", file)).GetProperty("cases").EnumerateArray();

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

    [Fact]
    public void Redirects()
    {
        var cases = Cases("redirect-uri.json");
        Assert.NotEmpty(cases);
        foreach (var row in cases)
        {
            var registered = row.GetProperty("registered").EnumerateArray().Select(item => item.GetString()!).ToArray();
            string requested = row.GetProperty("redirect_uri").GetString()!;
            Func<string, bool>? checker = row.GetProperty("public_suffix_list").GetBoolean() ? PublicSuffixList.IsPublicSuffix : null;
            var expected = row.GetProperty("match").GetString();
            Assert.Equal(expected, RedirectUris.Match(registered, requested, checker));
            if (expected != null) Assert.Null(RedirectUris.CheckPattern(expected, checker));
            if (checker == null)
                foreach (var entry in registered.Where(RedirectUris.IsPattern))
                    Assert.NotNull(RedirectUris.CheckPattern(entry));
        }
    }

    [Fact]
    public void HostConfiguration()
    {
        Assert.True(PublicSuffixList.IsPublicSuffix("\ud800"));
        Assert.True(PublicSuffixList.IsPublicSuffix("co.uk\u3002"));
        Assert.True(PublicSuffixList.IsPublicSuffix("com"));
        Assert.Equal("publicsuffix.org", PublicSuffixList.Source.Host);
        Assert.True(PublicSuffixList.RuleCount > 5000);
        Assert.True(PublicSuffixList.Retrieved.Year >= 2026);
        Assert.Equal(64, PublicSuffixList.Sha256.Length);
        foreach (string value in new[] { "https://*.0.0.1/cb", "https://*.example.0x7f/cb", "https://*.example.org:99999/cb", "https://*.\ud800.example/cb", "*.example.org" })
            Assert.Equal(RedirectUriPatternRule.Syntax, RedirectUris.CheckPattern(value, PublicSuffixList.IsPublicSuffix)?.Rule);
        Assert.Equal(RedirectUriPatternRule.WildcardPlacement, RedirectUris.CheckPattern("https://*@example.org/cb")?.Rule);
        Assert.Equal(RedirectUriPatternRule.ParentDomain, RedirectUris.CheckPattern("https://*/cb")?.Rule);
        Assert.Null(RedirectUris.CheckPattern("https://*.example.org:443/cb", PublicSuffixList.IsPublicSuffix));
    }
}
