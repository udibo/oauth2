using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TenantConfiguration
{
    [Fact]
    public void RecordFormattingOmitsWrappedCredentials()
    {
        var client = new FakeTenantClient("app", Pkce.GenerateVerifier());
        var tokens = new FakeTenantTokens(Pkce.GenerateVerifier(), Pkce.GenerateVerifier());
        Assert.Equal("app", $"{client}");
        Assert.Equal(nameof(FakeTenantTokens), $"{tokens}");
    }

    [Fact]
    public void JsonNodeMetadataCountsEncodedBytesAndNestedArrays()
    {
        using var tenant = new FakeTenant();
        var metadata = new JsonObject
        {
            ["values"] = new JsonArray(1, true, null, "line\n", "\u0001", "\""),
            ["nested"] = new JsonObject()
        };
        Assert.NotEmpty(tenant.AddUser([], userMetadata: metadata));
        metadata["values"] = new JsonArray("a\0b");
        Assert.Throws<ArgumentException>(() => tenant.AddUser([], userMetadata: metadata));
        metadata["values"] = new string('é', 8192);
        Assert.Throws<ArgumentException>(() => tenant.AddUser([], userMetadata: metadata));
        JsonNode value = new JsonArray();
        for (int depth = 0; depth < 8; depth++) value = new JsonArray(value);
        metadata["values"] = value;
        Assert.Throws<ArgumentException>(() => tenant.AddUser([], userMetadata: metadata));
    }
}
