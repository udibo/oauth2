using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;


namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Runs the shared tenant suite with the caller's isolated fixture and local Vitest installation.</summary>
internal static class TenantContract
{
    internal static async Task RunAsync(ITenantContractFixture tenant, string workingDirectory, string vitest, string testScript, CancellationToken ct = default)
    {
        if (tenant.Client.Secret?.Expose() is null or "" or Secret.Placeholder)
            throw new ArgumentException("The tenant suite requires a confidential client.", nameof(tenant));
        using var http = tenant.CreateHttpClient();
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().ConfigureKestrel(o => o.Listen(IPAddress.Loopback, 0));
        builder.Services.AddRouting();
        builder.Logging.ClearProviders();
        var app = builder.Build();
        await using var lifetime = app.ConfigureAwait(false);
        string key = Guid.NewGuid().ToString("N");
        app.MapPost("/" + key + "/{command}", async (HttpContext context) =>
        {
            var args = (await JsonNode.ParseAsync(context.Request.Body, cancellationToken: ct).ConfigureAwait(false))!.AsArray();
            string Arg(int i) => (string)args[i]!;
            static IEnumerable<string> Strings(JsonNode? node) => node!.AsArray().Select(v => (string)v!);
            JsonNode? result = null;
            switch ((string)context.Request.RouteValues["command"]!)
            {
                case "setup": result = new JsonObject { ["issuer"] = tenant.Issuer.OriginalString, ["client"] = new JsonObject { ["id"] = tenant.Client.Id, ["secret"] = tenant.Client.Secret!.Expose() } }; break;
                case "user":
                    var profile = args.Count > 1 ? args[1] : null;
                    result = await tenant.AddUserAsync(Strings(args[0]), email: (string?)profile?["email"], emailVerified: (bool?)profile?["emailVerified"] ?? true, password: (bool?)profile?["password"] ?? true, cancellationToken: ct).ConfigureAwait(false);
                    break;
                case "link": result = await tenant.LinkAccountAsync(Arg(0), (string)args[1]!["provider"]!, (string?)args[1]!["email"], cancellationToken: ct).ConfigureAwait(false); break;
                case "organization": result = await tenant.AddOrganizationAsync(cancellationToken: ct).ConfigureAwait(false); break;
                case "member": await tenant.AddMemberAsync(Arg(0), Arg(1), Strings(args[2]), cancellationToken: ct).ConfigureAwait(false); break;
                case "remove": await tenant.RemoveMemberAsync(Arg(0), Arg(1), cancellationToken: ct).ConfigureAwait(false); break;
                case "deregister": await tenant.DeregisterPermissionAsync(Arg(0), cancellationToken: ct).ConfigureAwait(false); break;
                case "role": result = await tenant.AddRoleAsync(Strings(args[0]), cancellationToken: ct).ConfigureAwait(false); break;
                case "machine":
                    var machine = args[0]!;
                    var registered = await tenant.AddMachineClientAsync(Strings(machine["scopes"]), Strings(machine["permissions"]), (bool?)machine["confidential"] ?? true, cancellationToken: ct).ConfigureAwait(false);
                    var data = new JsonObject { ["id"] = registered.Id };
                    if (registered.Secret != null) data["secret"] = registered.Secret.Expose();
                    result = data;
                    break;
                case "grant":
                    var resource = args[0]!["resource"]!;
                    var subject = args[0]!["subject"]!;
                    await tenant.GrantResourceAsync(new((string)resource["type"]!, (string)resource["id"]!), (string)subject["id"]!, Strings(args[0]!["permissions"]), (string?)subject["type"] == "organization", cancellationToken: ct).ConfigureAwait(false);
                    break;
                case "signin":
                    var pair = await tenant.SignInAsync(Arg(0), args.Count > 1 ? (string?)args[1] : null, args.Count > 2 && (bool?)args[2]?["sameBrowser"] == true, ct).ConfigureAwait(false);
                    result = new JsonObject { ["access_token"] = pair.AccessToken.Expose(), ["refresh_token"] = pair.RefreshToken.Expose() };
                    break;
                case "send":
                    if (!Uri.TryCreate(Arg(0), UriKind.Absolute, out var target) || target.GetLeftPart(UriPartial.Authority) != tenant.Issuer.GetLeftPart(UriPartial.Authority) || target.UserInfo.Length != 0) throw new InvalidOperationException("Unexpected tenant origin.");
                    using (var request = new HttpRequestMessage(new HttpMethod(Arg(1)), target))
                    {
                        if (Arg(3).Length > 0) request.Content = new ByteArrayContent(Encoding.UTF8.GetBytes(Arg(3)));
                        foreach (var header in args[2]!.AsObject()) if (!request.Headers.TryAddWithoutValidation(header.Key, (string?)header.Value)) request.Content?.Headers.TryAddWithoutValidation(header.Key, (string?)header.Value);
                        using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
                        var headers = new JsonObject();
                        foreach (var header in response.Headers.Concat(response.Content.Headers)) headers[header.Key] = string.Join(", ", header.Value);
                        result = new JsonObject { ["status"] = (int)response.StatusCode, ["headers"] = headers, ["body"] = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false) };
                    }
                    break;
                default: throw new InvalidOperationException();
            }
            await context.Response.WriteAsync(result?.ToJsonString() ?? "null", ct).ConfigureAwait(false);
        });
        await app.StartAsync(ct).ConfigureAwait(false);
        var info = new ProcessStartInfo("node") { WorkingDirectory = workingDirectory, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        info.Environment["UDIBO_TENANT_FIXTURE"] = app.Urls.Single() + "/" + key;
        var report = Path.GetTempFileName();
        try
        {
            string[] args = [vitest, "run", testScript, "--reporter=json", "--outputFile=" + report];
            foreach (var arg in args) info.ArgumentList.Add(arg);
            using var process = Process.Start(info)!;
            var output = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null, ct);
            var errors = process.StandardError.BaseStream.CopyToAsync(Stream.Null, ct);
            try { await process.WaitForExitAsync(ct).ConfigureAwait(false); }
            finally { if (!process.HasExited) process.Kill(true); }
            await app.StopAsync(ct).ConfigureAwait(false);
            await Task.WhenAll(output, errors).ConfigureAwait(false);
            CheckReport(process.ExitCode, await File.ReadAllTextAsync(report, ct).ConfigureAwait(false));
        }
        finally { File.Delete(report); }
    }

    // Never echo Vitest names, assertion messages or raw process output. They may contain credentials.
    internal static void CheckReport(int exitCode, string report)
    {
        try
        {
            var summary = JsonNode.Parse(report);
            if (summary?["testResults"] is JsonArray files)
            {
                var cases = files.SelectMany(file => file?["assertionResults"]?.AsArray() ?? throw new InvalidOperationException())
                    .Where(row => row?["ancestorTitles"] is JsonArray { Count: > 0 } names && (string?)names[0] == "Udibo Identity tenant contract").ToArray();
                var failed = Enumerable.Range(1, cases.Length).Where(i => (string?)cases[i - 1]!["status"] != "passed").ToArray();
                var distinct = cases.Select(row => (string?)row!["fullName"]).Where(name => !string.IsNullOrWhiteSpace(name)).Distinct(StringComparer.Ordinal).Count();
                if (exitCode == 0 && failed.Length == 0 && distinct >= 92) return;
                var categories = failed.Select(i => FailureCategory(cases[i - 1]!));
                throw new InvalidDataException($"Tenant suite exited {exitCode} with {distinct} distinct cases. Non-passing positions (one-based) [{string.Join(", ", failed)}] ({string.Join(", ", categories)}).");
            }
        }
        catch (Exception ex) when (ex is System.Text.Json.JsonException or InvalidOperationException or FormatException or ArgumentException) { }
        throw new InvalidDataException($"Tenant suite exited {exitCode} without a readable test report.");
    }

    private static string FailureCategory(JsonNode row)
    {
        var messages = row["failureMessages"]?.ToString() ?? "";
        if (messages.Contains("timed out", StringComparison.OrdinalIgnoreCase)) return "timeout";
        if (messages.Contains("AssertionError", StringComparison.Ordinal)) return "assertion";
        if (messages.Contains("fetch failed", StringComparison.Ordinal)) return "transport";
        if (messages.Contains("Fixture command failed", StringComparison.Ordinal)) return "fixture";
        return "other";
    }
}
