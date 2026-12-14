using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.AspNetCore;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class RequestLoggingAdapter
{
    private sealed class Capture : ILoggerProvider, ILogger
    {
        internal bool Enabled = true;
        internal bool Throw;
        internal readonly List<string> Messages = [];
        public void Dispose() { }
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => Enabled;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (Throw) throw new IOException();
            Messages.Add(formatter(state, exception));
        }
    }

    [Fact]
    public async Task MiddlewareRedactsBeforeCallingTheNextDelegate()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var capture = new Capture();
        await using var services = new ServiceCollection().AddLogging(builder => builder.AddProvider(capture))
            .AddSingleton<TimeProvider>(clock).BuildServiceProvider();
        var app = new ApplicationBuilder(services);
        app.UseUdiboOAuth2RequestLogging();
        app.Run(context =>
        {
            clock.Advance(TimeSpan.FromMilliseconds(2));
            if (context.Request.Method == "POST") throw new InvalidOperationException();
            context.Request.QueryString = new("?mutated=another");
            context.Response.StatusCode = 303;
            return Task.CompletedTask;
        });
        var run = app.Build();
        var ctx = new DefaultHttpContext();
        ctx.Request.Method = "GET";
        ctx.Request.PathBase = "/app";
        ctx.Request.Path = "/cb";
        ctx.Request.QueryString = new("?code=private&&code=second&lang+name&%0A=secret");
        await run(ctx);
        Assert.Equal("GET /app/cb?code=[redacted]&code=[redacted]&lang%20name=[redacted]&%0A=[redacted] 303 2ms", Assert.Single(capture.Messages));
        ctx.Request.Method = "POST";
        await Assert.ThrowsAsync<InvalidOperationException>(() => run(ctx));
        Assert.Equal("POST /app/cb?mutated=[redacted] 500 2ms", capture.Messages[1]);
        capture.Throw = true;
        await Assert.ThrowsAsync<InvalidOperationException>(() => run(ctx));
        capture.Throw = false;
        capture.Enabled = false;
        ctx.Request.Method = "GET";
        await run(ctx);
        Assert.Equal(2, capture.Messages.Count);
        Assert.Equal("/cb", RequestLogging.RedactedRequestTarget(new("https://app.example/cb#fragment")));
        Assert.Equal("/cb?next=[redacted]", RequestLogging.RedactedRequestTarget(new("https://app.example/cb?next=%3Fcode%3Dprivate")));
        Assert.Throws<ArgumentException>(() => RequestLogging.RedactedRequestTarget(new("/cb", UriKind.Relative)));
    }

    [Fact]
    public async Task InProcessCallsGroupUntilOuterCompletion()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var capture = new Capture();
        await using var services = new ServiceCollection().AddLogging(builder => builder.AddProvider(capture))
            .AddSingleton<TimeProvider>(clock).BuildServiceProvider();
        var app = new ApplicationBuilder(services);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task late = Task.CompletedTask;
        RequestDelegate? run = null;
        static DefaultHttpContext Context(string path) => new() { Request = { Path = path, Method = "GET" } };
        app.UseUdiboOAuth2RequestLogging();
        app.Run(async context =>
        {
            if (context.Request.Path == "/outer")
            {
                await run!(Context("/inner")).ConfigureAwait(false);
                late = run(Context("/late"));
            }
            if (context.Request.Path == "/late") await resume.Task.WaitAsync(ct).ConfigureAwait(false);
            clock.Advance(TimeSpan.FromMilliseconds(0.5));
        });
        run = app.Build();
        await run(Context("/outer"));
        Assert.Equal("GET /outer 200 1ms [GET /inner 200 1ms]", Assert.Single(capture.Messages));
        resume.SetResult();
        await late.ConfigureAwait(true);
        Assert.Equal("(in-process) GET /late 200 1ms", capture.Messages[1]);
    }
}
