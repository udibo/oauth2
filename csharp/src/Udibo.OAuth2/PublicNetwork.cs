using System.Net;
using System.Net.Sockets;

namespace Udibo.OAuth2;

/// <summary>Outbound transport restricted to publicly routable IP addresses.</summary>
/// <example><code>
/// static bool PublicAddress(System.Net.IPAddress address) =&gt; PublicNetwork.IsPublic(address);
/// </code></example>
public static class PublicNetwork
{
    /// <summary>Checks an actual destination, including the IPv4 address carried by NAT64 or IPv4-mapped IPv6.</summary>
    public static bool IsPublic(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var bytes = address.GetAddressBytes();
        if (bytes.Length == 4) return PublicV4(bytes);
        if (address.IsIPv4MappedToIPv6 || bytes is [0, 100, 255, 155, 0, 0, 0, 0, 0, 0, 0, 0, ..])
            return PublicV4(bytes.AsSpan(12));
        return (bytes[0] & 0xe0) == 0x20 && bytes is not
            ([32, 2, ..] or [32, 1, < 2, ..] or [32, 1, 13, 184, ..] or [63, 255, < 16, ..]);
    }

    private static bool PublicV4(ReadOnlySpan<byte> ip) => ip is not
        ([0 or 10 or 127 or >= 224, ..] or [100, >= 64 and < 128, ..] or [169, 254, ..] or
        [172, >= 16 and < 32, ..] or [192, 0, 0 or 2, ..] or [192, 88, 99, ..] or [192, 168, ..] or
        [198, 18 or 19, ..] or [198, 51, 100, ..] or [203, 0, 113, ..]);

    /// <summary>Creates a direct HTTP/1.1 or HTTP/2 transport for an injected HttpClient.
    /// Redirects, cookies and proxies are disabled. The caller owns the handler.</summary>
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Reliability", "CA2000", Justification = "DelegatingHandler owns and disposes the inner handler.")]
    public static HttpMessageHandler CreateHandler() => new GuardedHandler(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        ConnectCallback = async (context, cancellationToken) =>
        {
            var endpoint = context.DnsEndPoint;
            string host = endpoint.Host.TrimEnd('.');
            if (host.Length == 0 || host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
                throw new HttpRequestException("Local host refused.");
            var addresses = await Dns.GetHostAddressesAsync(endpoint.Host, cancellationToken).ConfigureAwait(false);
            return await ConnectAsync(addresses, endpoint.Port, DialAsync, cancellationToken).ConfigureAwait(false);
        }
    });

    internal static async Task<Stream> ConnectAsync(IPAddress[] addresses, int port,
        Func<IPEndPoint, CancellationToken, Task<Stream>> dial, CancellationToken cancellationToken)
    {
        if (addresses.Length == 0 || !addresses.All(IsPublic)) throw new HttpRequestException("Non-public destination refused.");
        foreach (var address in addresses)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try { return await dial(new IPEndPoint(address, port), cancellationToken).ConfigureAwait(false); }
            catch (SocketException) when (!cancellationToken.IsCancellationRequested) { }
        }
        throw new HttpRequestException("No destination could be reached.");
    }

    internal static async Task<Stream> DialAsync(IPEndPoint endpoint, CancellationToken cancellationToken)
    {
        Socket? socket = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            socket.NoDelay = true;
            await socket.ConnectAsync(endpoint, cancellationToken).ConfigureAwait(false);
            var stream = new NetworkStream(socket, ownsSocket: true);
            socket = null;
            return stream;
        }
        finally { socket?.Dispose(); }
    }

    private sealed class GuardedHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            // QUIC does not use the TCP ConnectCallback.
            if (request.Version.Major > 2 || request.VersionPolicy == HttpVersionPolicy.RequestVersionOrHigher)
                throw new HttpRequestException("This transport requires HTTP/1.1 or HTTP/2 without protocol upgrades.");
            return base.SendAsync(request, cancellationToken);
        }

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken) =>
            throw new NotSupportedException("Use SendAsync.");
    }
}
