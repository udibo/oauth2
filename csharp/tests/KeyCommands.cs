using System.Diagnostics;
using System.Globalization;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class KeyCommands
{
    private static async Task<(int Code, string Output, string Error)> RunAsync(params string[] args)
    {
        using var output = new StringWriter(CultureInfo.InvariantCulture);
        using var error = new StringWriter(CultureInfo.InvariantCulture);
        var code = await Cli.Program.RunAsync(args, output, error, new ManualClock(DateTimeOffset.UnixEpoch), TestContext.Current.CancellationToken).ConfigureAwait(true);
        return (code, output.ToString(), error.ToString());
    }

    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    public async Task KeyGenerationRespectsPlatformSupport(string algorithm)
    {
        var result = await RunAsync("oidc", "keygen", "--alg", algorithm);
        if (System.Security.Cryptography.MLDsa.IsSupported)
        {
            Assert.Equal(0, result.Code);
            Assert.Equal(algorithm, SigningKey.Import(new(result.Output)).Algorithm);
        }
        else
        {
            Assert.Equal(1, result.Code);
            Assert.Empty(result.Output);
            Assert.Contains("algorithm support", result.Error, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(true, "100640", "100600", "10640")]
    [InlineData(false, "81a0", "8180", "11a0")]
    public void UnixFileMetadataUsesPlatformRadix(bool mac, string mode, string replacement, string fifo)
    {
        var command = Cli.Program.StatCommand("/tmp/file name", mac);
        Assert.False(command.UseShellExecute);
        Assert.Equal(new[] { mac ? "-f" : "-c", mac ? "%p %u %g" : "%f %u %g", "/tmp/file name" }, command.ArgumentList);
        var before = Cli.Program.RegularFileStat(0, mode + " 42 17\n", mac);
        Assert.Equal(mode + " 42 17", before);
        Assert.Null(Cli.Program.ReplacementWarning(before, before, mac));
        var warning = Cli.Program.ReplacementWarning(before, replacement + " 1 2", mac);
        Assert.Contains("owner 42, group 17, mode 640", warning, StringComparison.Ordinal);
        Assert.ThrowsAny<Exception>(() => Cli.Program.RegularFileStat(0, fifo + " 1 2", mac));
        Assert.ThrowsAny<Exception>(() => Cli.Program.RegularFileStat(1, before, mac));
    }

    [Fact]
    public async Task HelpAndInvalidArgumentsNeverEchoInput()
    {
        foreach (var name in new[] { "keygen", "rotate", "unknown" })
        {
            var help = await RunAsync("oidc", name, "--help");
            Assert.Equal(0, help.Code);
            Assert.Contains("Usage", help.Output, StringComparison.Ordinal);
        }
        var version = await RunAsync("-V");
        Assert.StartsWith("udibo-oauth2 ", version.Output, StringComparison.Ordinal);
        string[][] invalid = [[], ["oidc", "keygen", "--alg=hidden"], ["oidc", "keygen", "--alg"], ["oidc", "keygen", "hidden"], ["oidc", "rotate"], ["oidc", "rotate", "--keys=hidden"], ["oidc", "rotate", "--keys=hidden", "--token-lifetime=1"], ["oidc", "rotate", "--keys={hidden}", "--token-lifetime=1", "--stdout"]];
        foreach (var args in invalid)
        {
            var result = await RunAsync(args);
            Assert.Equal(1, result.Code);
            Assert.Empty(result.Output);
            Assert.DoesNotContain("hidden", result.Error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RotateInPlaceWithoutDisclosingPrivateMaterial()
    {
        var ct = TestContext.Current.CancellationToken;
        var ec = await RunAsync("oidc", "keygen");
        var rsa = await RunAsync("oidc", "keygen", "--alg", "RS256");
        Assert.Equal("ES256", SigningKey.Import(new(ec.Output)).Algorithm);
        Assert.Equal("RS256", SigningKey.Import(new(rsa.Output)).Algorithm);
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var file = Path.Combine(directory.FullName, "current");
            var second = Path.Combine(directory.FullName, "other");
            async Task<(int Code, string Output, string Error)> RotateAsync(params string[] more) => await RunAsync(["oidc", "rotate", "--keys", file, "--token-lifetime", "60", .. more]).ConfigureAwait(true);
            await File.WriteAllTextAsync(file, ec.Output, ct);
            if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
            var first = await RotateAsync("--out", file);
            Assert.Equal(0, first.Code);
            Assert.Empty(first.Output);
            Assert.Contains("1970-01-01T00:06:00", first.Error, StringComparison.Ordinal);
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(file));
                Assert.Contains("600", first.Error, StringComparison.Ordinal);
                var link = Path.Combine(directory.FullName, "link");
                File.CreateSymbolicLink(link, file);
                Assert.Equal(1, (await RotateAsync("--out", link)).Code);
                using var fifo = Process.Start(new ProcessStartInfo("/usr/bin/mkfifo") { ArgumentList = { second }, UseShellExecute = false })!;
                await fifo.WaitForExitAsync(ct);
                Assert.Equal(0, fifo.ExitCode);
                Assert.Equal(1, (await RotateAsync("--out", second)).Code);
                File.Delete(second);
            }
            var next = await RotateAsync("--out", second, "--stdout");
            Assert.Equal(0, next.Code);
            Assert.Equal(await File.ReadAllTextAsync(second, ct), next.Output);
            var old = JsonNode.Parse(next.Output)!["previous"]!.AsArray();
            Assert.Equal(2, old.Count);
            Assert.True(JsonNode.DeepEquals(old[1], JsonNode.Parse(ec.Output)));
            Assert.Equal(1, (await RotateAsync("--out", directory.FullName)).Code);
            Assert.Equal(1, (await RotateAsync("--alg=RS256", "--stdout")).Code);
            await File.WriteAllTextAsync(file, "[" + ec.Output + "," + rsa.Output + "]", ct);
            var selected = await RotateAsync("--stdout", "--alg=RS256");
            Assert.Equal("RS256", (string?)JsonNode.Parse(selected.Output)!["previous"]![0]!["alg"]);
            foreach (var invalid in new[] { "[]", "{}", "not json", "{\"current\":[],\"previous\":{}}", new string('x', 1048577) })
            {
                await File.WriteAllTextAsync(file, invalid, ct);
                Assert.Equal(1, (await RotateAsync("--out", file)).Code);
                Assert.Equal(invalid, await File.ReadAllTextAsync(file, ct));
            }
        }
        finally { directory.Delete(true); }
    }
}
