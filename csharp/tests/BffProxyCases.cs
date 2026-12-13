using System.Text.Json.Nodes;
using Xunit;
namespace Udibo.OAuth2.Tests;

public sealed class BffProxyCases
{
    [Fact]
    public void ForwardingTargets()
    {
        foreach (var row in JsonNode.Parse(Replay.Load("vectors", "bff-proxy-url.json"))!["cases"]!.AsArray())
        {
            var destination = BffProxyUrl.Resolve(new((string)row!["base"]!, UriKind.Absolute), (string)row["request_url"]!, (string?)row["strip_prefix"]);
            if (row["error"] != null) Assert.Null(destination);
            else Assert.Equal((string)row["url"]!, destination);
        }
    }
}
