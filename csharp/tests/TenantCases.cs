using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TenantCases
{
    [Fact]
    public async Task SharedTenantContractAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tenant = new FakeTenant();
        using var http = tenant.CreateHttpClient();
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        await using var app = builder.Build();
        string key = Guid.NewGuid().ToString("N");
        app.MapPost("/" + key + "/{command}", async (HttpContext context) =>
        {
            var args = (await JsonNode.ParseAsync(context.Request.Body, cancellationToken: ct).ConfigureAwait(true))!.AsArray();
            string Arg(int i) => (string)args[i]!;
            static IEnumerable<string> Strings(JsonNode? node) => node!.AsArray().Select(v => (string)v!);
            JsonNode? result = null;
            switch ((string)context.Request.RouteValues["command"]!)
            {
                case "setup": result = new JsonObject { ["issuer"] = tenant.Issuer.OriginalString, ["client"] = new JsonObject { ["id"] = tenant.Client.Id, ["secret"] = tenant.Client.Secret!.Expose() } }; break;
                case "user":
                    var profile = args.Count > 1 ? args[1] : null;
                    result = tenant.AddUser(Strings(args[0]), email: (string?)profile?["email"], emailVerified: (bool?)profile?["emailVerified"] ?? true, password: (bool?)profile?["password"] ?? true);
                    break;
                case "link": result = tenant.LinkAccount(Arg(0), (string)args[1]!["provider"]!, (string?)args[1]!["email"]); break;
                case "organization": result = tenant.AddOrganization(); break;
                case "member": tenant.AddMember(Arg(0), Arg(1), Strings(args[2])); break;
                case "remove": tenant.RemoveMember(Arg(0), Arg(1)); break;
                case "deregister": tenant.DeregisterPermission(Arg(0)); break;
                case "machine":
                    var machine = args[0]!;
                    var registered = tenant.AddMachineClient(Strings(machine["scopes"]), Strings(machine["permissions"]), (bool?)machine["confidential"] ?? true);
                    var data = new JsonObject { ["id"] = registered.Id };
                    if (registered.Secret != null) data["secret"] = registered.Secret.Expose();
                    result = data;
                    break;
                case "grant":
                    var resource = args[0]!["resource"]!;
                    var subject = args[0]!["subject"]!;
                    tenant.GrantResource(new((string)resource["type"]!, (string)resource["id"]!), (string)subject["id"]!, Strings(args[0]!["permissions"]), (string?)subject["type"] == "organization");
                    break;
                case "signin":
                    var pair = await tenant.SignInAsync(Arg(0), args.Count > 1 ? (string?)args[1] : null, args.Count > 2 && (bool?)args[2]?["sameBrowser"] == true, ct).ConfigureAwait(true);
                    result = new JsonObject { ["access_token"] = pair.AccessToken.Expose(), ["refresh_token"] = pair.RefreshToken.Expose() };
                    break;
                case "send":
                    using (var request = new HttpRequestMessage(new HttpMethod(Arg(1)), new Uri(Arg(0))))
                    {
                        if (Arg(3).Length > 0) request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(Arg(3)));
                        foreach (var header in args[2]!.AsObject()) if (!request.Headers.TryAddWithoutValidation(header.Key, (string?)header.Value)) request.Content?.Headers.TryAddWithoutValidation(header.Key, (string?)header.Value);
                        using var response = await http.SendAsync(request, ct).ConfigureAwait(true);
                        var headers = new JsonObject();
                        foreach (var header in response.Headers.Concat(response.Content.Headers)) headers[header.Key] = string.Join(", ", header.Value);
                        result = new JsonObject { ["status"] = (int)response.StatusCode, ["headers"] = headers, ["body"] = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(true) };
                    }
                    break;
                default: throw new InvalidOperationException();
            }
            await context.Response.WriteAsync(result?.ToJsonString() ?? "null", ct).ConfigureAwait(true);
        });
        await app.StartAsync(ct);
        var info = new ProcessStartInfo("node") { WorkingDirectory = Path.GetFullPath("../../../../", AppContext.BaseDirectory), UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        info.Environment["UDIBO_TENANT_FIXTURE"] = app.Urls.Single() + "/" + key;
        var report = Path.Combine(AppContext.BaseDirectory, "TestResults", key + ".json");
        string[] args = ["../typescript/node_modules/vitest/vitest.mjs", "run", "scripts/tenant.test.ts", "--reporter=json", "--outputFile=" + report, "-t", "(introspection|GET /api/memberships|POST /api/check|client credentials and the resource-grants API|the account API|the account sessions API|the linked accounts API)"];
        foreach (var arg in args) info.ArgumentList.Add(arg);
        using var process = Process.Start(info)!;
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var errors = process.StandardError.ReadToEndAsync(ct);
        try { await process.WaitForExitAsync(ct); }
        finally { if (!process.HasExited) process.Kill(true); }
        await app.StopAsync(ct);
        var message = (await output.ConfigureAwait(true)) + (await errors.ConfigureAwait(true));
        Assert.True(process.ExitCode == 0, message);
        Assert.Equal(50, (int)JsonNode.Parse(await File.ReadAllTextAsync(report, ct))!["numPassedTests"]!);
    }
}
