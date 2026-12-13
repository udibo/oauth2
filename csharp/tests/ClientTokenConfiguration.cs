using System.Text.Json;
using System.Text.Json.Nodes;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ClientTokenConfiguration
{
    [Fact]
    public async Task StoresAreIndependentAndCancellationPreservesStateAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var tokens = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var bundle = new TokenBundle(new("access"), TokenScheme.DPoP) { IdToken = new("id"), Scope = Scope.Parse("openid"), AccessTokenExpiresAt = DateTimeOffset.UnixEpoch };
        var secret = new Secret("refresh");
        await tokens.SetAsync(bundle, ct);
        await refresh.SetAsync(secret, ct);
        await Assert.ThrowsAsync<OperationCanceledException>(() => tokens.ClearAsync(new(true)));
        await Assert.ThrowsAsync<OperationCanceledException>(() => refresh.ClearAsync(new(true)));
        await Assert.ThrowsAsync<ArgumentException>(() => refresh.SetAsync(new(""), ct));
        Assert.Same(bundle, await tokens.GetAsync(ct));
        await tokens.ClearAsync(ct);
        Assert.Null(await tokens.GetAsync(ct));
        Assert.True((await refresh.GetAsync(ct))!.Matches(secret));
        await refresh.ClearAsync(ct);
        Assert.True(await refresh.GetAsync(ct) is null);
    }

    [Fact]
    public void ExplicitPersistenceIsTheOnlyRawJsonPath()
    {
        var bundle = new TokenBundle(new("sensitive-value"), TokenScheme.DPoP) { IdToken = new("sensitive-identity"), Scope = Scope.Parse("openid"), AccessTokenExpiresAt = DateTimeOffset.UnixEpoch };
        var stored = bundle.ToStored();
        Assert.DoesNotContain("sensitive", JsonSerializer.Serialize(bundle), StringComparison.Ordinal);
        Assert.DoesNotContain("sensitive", JsonSerializer.Serialize(stored), StringComparison.Ordinal);
        var data = stored.ExposeJson();
        var read = StoredTokenBundle.FromJson(JsonNode.Parse(data.ToJsonString())!.AsObject()).Restore();
        Assert.True(read.AccessToken.Matches(bundle.AccessToken));
        Assert.True(read.IdToken!.Matches(bundle.IdToken));
        Assert.Equal(bundle.TokenType, read.TokenType);
        Assert.Equal(bundle.AccessTokenExpiresAt, read.AccessTokenExpiresAt);
        Assert.Equal(bundle.Scope, read.Scope);
        data["tokenType"] = "Bearer";
        data["accessTokenExpiresAt"] = 0;
        Assert.Equal(TokenScheme.Bearer, StoredTokenBundle.FromJson(data).Restore().TokenType);
        data["accessTokenExpiresAt"] = "0";
        Assert.Throws<JsonException>(() => StoredTokenBundle.FromJson(data));
        data["accessTokenExpiresAt"] = new JsonObject();
        Assert.Throws<JsonException>(() => StoredTokenBundle.FromJson(data));
        data["tokenType"] = "Basic";
        Assert.Throws<JsonException>(() => StoredTokenBundle.FromJson(data));
        Assert.Throws<JsonException>(() => StoredTokenBundle.FromJson(new()));
        Assert.Throws<JsonException>(() => StoredTokenBundle.FromJson(new(new JsonNodeOptions { PropertyNameCaseInsensitive = true })));
        Assert.Throws<ArgumentException>(() => new TokenBundle(new(""), TokenScheme.Bearer));
        Assert.Throws<ArgumentException>(() => new TokenBundle(new("a"), TokenScheme.Bearer) { IdToken = new("") });
        Assert.Throws<ArgumentOutOfRangeException>(() => new TokenBundle(new("a"), (TokenScheme)42));
    }
}
