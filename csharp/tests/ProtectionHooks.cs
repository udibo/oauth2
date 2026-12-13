using Udibo.OAuth2.Identity;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ProtectionHooks
{
    private sealed class RangeHandler : HttpMessageHandler
    {
        internal Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> Respond { get; set; } = null!;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) => Respond(request, cancellationToken);
    }
    [Fact]
    public async Task RangeHandlerReceivesOnlyThePrefixAndIsBoundedAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var handler = new RangeHandler();
        using var client = new HttpClient(handler, false);
        var options = new BreachedPasswordOptions { FailOpen = false };
        var check = new BreachedPasswordValidator(client, options);
        var candidate = new Secret("abc");
        const string suffix = "E364706816ABA3E25717850C26C9CD0D89D";
        string? path = null;
        bool padded = false;
        handler.Respond = (request, _) =>
        {
            path = request.RequestUri!.AbsoluteUri;
            padded = request.Headers.GetValues("Add-Padding").Single() == "true";
            return Task.FromResult(new HttpResponseMessage { Content = new StringContent("\uFEFF" + suffix + ":2\r\n") });
        };
        Assert.Contains("breach", await check.ValidateAsync(candidate, ct), StringComparison.Ordinal);
        Assert.Equal("https://api.pwnedpasswords.com/range/A9993", path);
        Assert.True(padded);
        Assert.Null(await new BreachedPasswordValidator(client, options with { Threshold = 3 }).ValidateAsync(candidate, ct));
        var events = new List<IdentityEvent>();
        var bounded = new BreachedPasswordValidator(client, options with { MaxResponseBytes = 4, OnEventAsync = (e, _) => { events.Add(e); return Task.CompletedTask; } });
        handler.Respond = async (_, token) =>
        {
            var content = new ByteArrayContent(new byte[5]);
            await content.LoadIntoBufferAsync(token).ConfigureAwait(true);
            return new HttpResponseMessage { Content = content };
        };
        Assert.NotNull(await bounded.ValidateAsync(candidate, ct));
        Assert.False(Assert.Single(events).FailedOpen);
        Assert.Equal("breached_password", Assert.Single(events).Validator);
        handler.Respond = (_, _) => throw new IOException();
        Assert.Null(await new BreachedPasswordValidator(client, options with { FailOpen = true, OnEventAsync = (_, _) => throw new IOException() }).ValidateAsync(candidate, ct));
        Assert.NotNull(await check.ValidateAsync(candidate, ct));
        Assert.Throws<ArgumentException>(() => new BreachedPasswordValidator(client, options with { BaseUrl = new Uri("http://example.org/") }));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        handler.Respond = async (_, token) => { await cancel.CancelAsync().ConfigureAwait(true); token.ThrowIfCancellationRequested(); return new HttpResponseMessage(); };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => check.ValidateAsync(candidate, cancel.Token));
    }
    [Fact]
    public async Task CaptchaDelegateDistinguishesRefusalFromOutageAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var token = new Secret("challenge");
        var context = new CaptchaVerifyContext("192.0.2.1", "signup");
        CaptchaProvider provider = (received, details, _) => Task.FromResult(new CaptchaVerifyResult(received.Matches(token) && details == context, 0.9));
        Assert.True((await Captcha.VerifyAsync(provider, token, false, context, cancellationToken: ct)).Passed);
        Assert.False((await Captcha.VerifyAsync(provider, null, true, cancellationToken: ct)).Passed);
        Assert.False((await Captcha.VerifyAsync(provider, token, true, cancellationToken: ct)).Passed);
        Assert.False((await Captcha.VerifyAsync(null, null, false, cancellationToken: ct)).Challenged);
        CaptchaProvider outage = (_, _, _) => throw new IOException();
        Assert.Equal(new CaptchaOutcome(false, true, true), await Captcha.VerifyAsync(outage, token, false, cancellationToken: ct));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        await cancel.CancelAsync().ConfigureAwait(true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Captcha.VerifyAsync(outage, token, true, cancellationToken: cancel.Token));
    }
}
