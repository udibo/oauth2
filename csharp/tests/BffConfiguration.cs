using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class BffConfiguration
{
    private static readonly BffOptions Valid = new()
    {
        Origin = new("https://app.example"),
        Issuer = new("https://op.example"),
        ClientId = "app",
        Pending = new MemoryAuthRequestStorage(TimeProvider.System, shared: true),
        Sessions = new MemorySessionStore(TimeProvider.System)
    };

    [Fact]
    public async Task RejectsIncompatibleOptionsAsync()
    {
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Pending = null }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Cookie = new() { Name = "__Host-oauth2_login_state" } }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { CsrfHeader = "Sec-Fetch-Site" }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { CsrfValue = "" }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { DefaultReturnTo = "//example.org" }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { SessionMaxAge = TimeSpan.Zero }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Origin = new("https://app.example/path") }));
        var bff = new Bff(Valid);
        using var request = new HttpRequestMessage(HttpMethod.Get, Valid.Origin);
        Assert.Null(await bff.ReadSessionAsync(request, TestContext.Current.CancellationToken));
        using var response = await bff.HandleAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public void ReplacementIsBoundToOutstandingTabs()
    {
        var options = Valid with { Cookie = new() { SameSite = BffSameSite.Strict }, SessionBinding = Pkce.GenerateVerifier() };
        var bff = new Bff(options);
        using var response = new HttpResponseMessage();
        var session = new Secret("private-session");
        bff.WritePending(response, ["first", "second"], session);
        var parts = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0].Split('=')[1].Split('.');
        Assert.DoesNotContain(session.Expose(), parts[^1], StringComparison.Ordinal);
        var replica = new Bff(options);
        Assert.True(session.Matches(replica.Recorded(parts, ["first", "second"])!));
        Assert.Null(replica.Recorded(parts, ["other"]));
    }
}
