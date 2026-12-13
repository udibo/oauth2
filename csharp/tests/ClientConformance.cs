using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ClientConformance
{
    [Theory]
    [InlineData(false, false, false, false)]
    [InlineData(false, false, true, false)]
    [InlineData(true, false, false, false)]
    [InlineData(true, true, false, false)]
    [InlineData(false, false, false, true)]
    [InlineData(false, true, false, true)]
    public async Task RunSharedSuitesAsync(bool server, bool adapter, bool identity, bool bff)
    {
        var ct = TestContext.Current.CancellationToken;
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        using var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false, UseProxy = false };
        using var http = new HttpClient(handler, false) { Timeout = Timeout.InfiniteTimeSpan };
        using var control = new ClientControl(http);
        var serverControl = new ServerControl();
        if (adapter && server) ServerControl.RegisterAdapter(builder.Services);
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(true);
        if (bff) new BffControl().Map(app, adapter);
        else if (identity) new IdentityControl().Map(app);
        else if (server) serverControl.Map(app, adapter);
        else app.MapPost("/__conformance/clock", control.HandleAsync);
        app.MapPost("/__conformance/client/{command}", control.HandleAsync);
        await app.StartAsync(ct);
        var info = new ProcessStartInfo("node")
        {
            WorkingDirectory = Path.GetFullPath("../../../../../conformance/runner", AppContext.BaseDirectory),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        string[] args = ["src/cli.ts", bff ? "--bff-target" : identity ? "--identity-target" : server ? "--target" : "--client-target", app.Urls.Single(), "--lang", "csharp"];
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var errors = process.StandardError.ReadToEndAsync(ct);
        try { await process.WaitForExitAsync(ct); }
        finally { if (!process.HasExited) process.Kill(true); }
        await app.StopAsync(ct);
        Assert.True(process.ExitCode == 0, (await output.ConfigureAwait(true)) + (await errors.ConfigureAwait(true)));
    }
}
