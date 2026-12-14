using System.Diagnostics;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Udibo.OAuth2.Cli;

internal static partial class Program
{
    private const string Algorithms = "ES256|RS256|ML-DSA-44|ML-DSA-65|ML-DSA-87";
    private const string Usage = "Usage: udibo-oauth2 oidc keygen | oidc rotate | idp dev | --version\nUse --help after a command for its options.";
    private const int MaxBytes = 1024 * 1024;
    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032", Justification = "Internal usage errors carry only a safe operator message.")]
    private sealed class CommandError(string message) : Exception(message);

    private static Task<int> Main(string[] args) => RunAsync(args, Console.Out, Console.Error, TimeProvider.System);

    internal static async Task<int> RunAsync(string[] args, TextWriter output, TextWriter error, TimeProvider clock, CancellationToken ct = default)
    {
        ct.ThrowIfCancellationRequested();
        if (args.Any(v => v is "-h" or "--help"))
        {
            await output.WriteLineAsync(args switch
            {
                ["idp", "dev", ..] => DevHelp,
                ["oidc", "keygen", ..] => "Usage: udibo-oauth2 oidc keygen [--alg <" + Algorithms + ">]\nWrite a private signing JWK to stdout. The default is ES256.",
                ["oidc", "rotate", ..] => "Usage: udibo-oauth2 oidc rotate --keys <file> (--out <file> | --stdout) --token-lifetime <seconds> [--alg <" + Algorithms + ">]\nRotate one private key and keep the old key in previous. The default is the first current key. Supply a private JWK, an array, or { current, previous }. --stdout prints private material even when --out is set. --out uses mode 600 on Unix and inherits the directory ACL on Windows.",
                _ => Usage
            }).ConfigureAwait(false);
            return 0;
        }
        if (args is ["-V" or "--version"])
        {
            await output.WriteLineAsync("udibo-oauth2 " + typeof(Program).Assembly.GetName().Version!.ToString(3)).ConfigureAwait(false);
            return 0;
        }
        try
        {
            if (args is ["idp", "dev", ..]) { var config = await LoadAsync(args[2..], Environment.GetEnvironmentVariable, ct).ConfigureAwait(false); await ServeAsync(config, clock, output, null, ct).ConfigureAwait(false); return 0; }
            if (args is not ["oidc", "keygen" or "rotate", ..]) throw new CommandError(Usage);
            var rotate = args[1] == "rotate";
            if (!rotate && args.Length > 4) throw new CommandError("keygen accepts only one --alg.");
            var flags = new Dictionary<string, string>(StringComparer.Ordinal);
            for (int i = 2; i < args.Length; i++)
            {
                var parts = args[i].Split('=', 2);
                var name = parts[0];
                if (name == "--stdout" && parts.Length == 1 && rotate) { flags[name] = "true"; continue; }
                if (name != "--alg" && (!rotate || name is not ("--keys" or "--out" or "--token-lifetime"))) throw new CommandError("Unknown option. Use --help.");
                var value = parts.Length == 2 ? parts[1] : ++i < args.Length ? args[i] : null;
                if (string.IsNullOrEmpty(value) || value.StartsWith("--", StringComparison.Ordinal)) throw new CommandError(name + " needs a value.");
                if (!rotate && flags.Count != 0) throw new CommandError("Duplicate --alg.");
                flags[name] = value;
            }
            var algorithm = flags.GetValueOrDefault("--alg");
            if (!rotate)
            {
                var generated = SigningKey.Generate(Algorithm(algorithm ?? "ES256"));
                await output.WriteLineAsync(generated.ExportPrivate().Expose()).ConfigureAwait(false);
                await error.WriteLineAsync("Generated a private " + generated.Algorithm + " signing key. Store stdout as OIDC_SIGNING_KEY in your secret store. Never commit or log it.").ConfigureAwait(false);
            }
            else await RotateAsync(flags, algorithm, output, error, clock, ct).ConfigureAwait(false);
            return 0;
        }
        catch (CommandError ex) { await error.WriteLineAsync(ex.Message).ConfigureAwait(false); }
        catch (Exception ex) when (ex is System.Net.Sockets.SocketException or OverflowException or IOException or UnauthorizedAccessException or JsonException or CryptographicException or ArgumentException or InvalidOperationException or FormatException or NotSupportedException or KeyNotFoundException or System.ComponentModel.Win32Exception)
        {
            await error.WriteLineAsync(args is ["idp", ..] ? "Could not start the development provider. Check the configuration and listener." : "Could not process the signing keys. Check the JWK, algorithm support and file permissions.").ConfigureAwait(false);
        }
        return 1;
    }

    private static SigningAlgorithm Algorithm(string name) => name switch
    {
        "ES256" => SigningAlgorithm.ES256,
        "RS256" => SigningAlgorithm.RS256,
        "ML-DSA-44" => SigningAlgorithm.MLDsa44,
        "ML-DSA-65" => SigningAlgorithm.MLDsa65,
        "ML-DSA-87" => SigningAlgorithm.MLDsa87,
        _ => throw new CommandError("Expected --alg " + Algorithms)
    };

    private static async Task RotateAsync(Dictionary<string, string> flags, string? algorithm, TextWriter output, TextWriter error, TimeProvider clock, CancellationToken ct)
    {
        if (!flags.TryGetValue("--keys", out var input)) throw new CommandError("Pass --keys <file>.");
        var lifetime = flags.GetValueOrDefault("--token-lifetime");
        if (!int.TryParse(lifetime, NumberStyles.None, CultureInfo.InvariantCulture, out int seconds) || seconds is < 1 or > 315360000 || lifetime![0] == '0') throw new CommandError("Pass --token-lifetime in whole seconds from 1 to 315360000.");
        var print = flags.ContainsKey("--stdout");
        var path = flags.GetValueOrDefault("--out");
        if (path == null && !print) throw new CommandError("Choose --out <file> or --stdout for private key material.");
        if (input.TrimStart().StartsWith('{') || input.TrimStart().StartsWith('[')) throw new CommandError("--keys requires a path.");
        JsonNode? root;
        var payload = new byte[MaxBytes + 1];
        try
        {
            using var file = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            int count = await file.ReadAtLeastAsync(payload, payload.Length, false, ct).ConfigureAwait(false);
            if (count > MaxBytes) throw new CommandError("The --keys file exceeds 1 MiB.");
            root = JsonNode.Parse(payload.AsSpan(0, count), documentOptions: new() { AllowDuplicateProperties = false });
        }
        finally { CryptographicOperations.ZeroMemory(payload); }
        var set = root is JsonObject obj && obj.ContainsKey("current") ? obj : null;
        var raw = set == null ? root : set["current"];
        JsonArray current = raw is JsonArray many ? many.DeepClone().AsArray() : new JsonArray(raw?.DeepClone());
        JsonArray previous = set?.ContainsKey("previous") == true ? set["previous"]?.DeepClone() as JsonArray ?? throw new CommandError("Expected an array of previous keys.") : new();
        if (current.Count == 0 || previous.Any(item => item is not JsonObject)) throw new CommandError("Expected a nonempty current key set and valid previous keys.");
        var keys = current.Select(jwk => SigningKey.Import(new(jwk?.ToJsonString() ?? "null"))).ToArray();
        var retired = previous.Select(jwk => SigningKey.Import(new(jwk!.ToJsonString()))).ToArray();
        _ = new SigningKeys(keys, retired);
        algorithm ??= keys[0].Algorithm;
        var index = Array.FindIndex(keys, k => k.Algorithm == algorithm);
        if (index < 0) throw new CommandError("No current key with the requested algorithm.");
        var replacement = SigningKey.Generate(Algorithm(algorithm));
        var old = keys[index];
        keys[index] = replacement;
        _ = new SigningKeys(keys, [old, .. retired]);
        previous.Insert(0, current[index]!.DeepClone());
        current[index] = JsonNode.Parse(replacement.ExportPrivate().Expose());
        var result = new JsonObject { ["current"] = current, ["previous"] = previous }.ToJsonString() + "\n";
        if (Encoding.UTF8.GetByteCount(result) > MaxBytes) throw new CommandError("The rotated key set exceeds 1 MiB.");
        if (print) await output.WriteAsync(result).ConfigureAwait(false);
        if (path != null) await ReplaceAsync(Path.GetFullPath(path), result, error, ct).ConfigureAwait(false);
        var retire = clock.GetUtcNow().AddSeconds(seconds + 300).ToString("O", CultureInfo.InvariantCulture);
        await error.WriteLineAsync("Rotated " + algorithm + " to kid " + replacement.KeyId + ". Retain kid " + JsonEncodedText.Encode(old.KeyId).ToString() + " for the longest token lifetime plus five minutes after the last signer switches. If all switch now, remove it no earlier than " + retire + ".").ConfigureAwait(false);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Performance", "CA1849", Justification = "Only Flush(true) requests a durable filesystem sync before rename.")]
    private static async Task ReplaceAsync(string path, string contents, TextWriter error, CancellationToken ct)
    {
        const UnixFileMode mode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        bool exists = true;
        try
        {
            if ((File.GetAttributes(path) & (FileAttributes.ReparsePoint | FileAttributes.Directory | FileAttributes.Device)) != 0) throw new CommandError("--out must be a regular file or a new path.");
        }
        catch (FileNotFoundException) { exists = false; }
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        string? before = null;
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = mode;
            if (exists) before = await StatAsync(path, ct).ConfigureAwait(false);
        }
        else if (path.AsSpan(Path.GetPathRoot(path)!.Length).Contains(':')) throw new CommandError("Expected a regular output path.");
        var temporary = path + "." + Path.GetRandomFileName();
        var created = false;
        try
        {
            using (var destination = new FileStream(temporary, options))
            {
                created = true;
                if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(destination.SafeFileHandle, mode);
                var bytes = Encoding.UTF8.GetBytes(contents);
                try { await destination.WriteAsync(bytes, ct).ConfigureAwait(false); }
                finally { CryptographicOperations.ZeroMemory(bytes); }
                destination.Flush(true);
            }
            if (before != null)
            {
                var after = await StatAsync(temporary, ct).ConfigureAwait(false);
                if (ReplacementWarning(before, after, OperatingSystem.IsMacOS()) is { } warning)
                    await error.WriteLineAsync(warning).ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            File.Move(temporary, path, exists);
            created = false;
        }
        finally { if (created) File.Delete(temporary); }
    }

    // UnixFileMode strips file type bits. Inspect the entry without opening a FIFO or following a link.
    private static async Task<string> StatAsync(string path, CancellationToken ct)
    {
        var mac = OperatingSystem.IsMacOS();
        var info = StatCommand(path, mac);
        using var process = Process.Start(info)!;
        var value = await process.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
        await process.WaitForExitAsync(ct).ConfigureAwait(false);
        return RegularFileStat(process.ExitCode, value, mac);
    }

    internal static ProcessStartInfo StatCommand(string path, bool mac)
    {
        var info = new ProcessStartInfo("/usr/bin/stat") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        info.ArgumentList.Add(mac ? "-f" : "-c");
        info.ArgumentList.Add(mac ? "%p %u %g" : "%f %u %g");
        info.ArgumentList.Add(path);
        return info;
    }

    internal static string? ReplacementWarning(string before, string after, bool mac)
    {
        if (before == after) return null;
        var original = before.Split(' ');
        var changed = after.Split(' ');
        var warnings = new List<string>();
        if (original[1] != changed[1]) warnings.Add("owner " + original[1]);
        if (original[2] != changed[2]) warnings.Add("group " + original[2]);
        if (original[0] != changed[0]) warnings.Add("mode " + Convert.ToString(Convert.ToInt32(original[0], mac ? 8 : 16) & 4095, 8));
        return "Warning: --out will replace " + string.Join(", ", warnings) + ". The new file has mode 600. Restore access for the service if needed.";
    }

    internal static string RegularFileStat(int exitCode, string value, bool mac)
    {
        if (exitCode != 0 || (Convert.ToInt32(value.Split(' ')[0], mac ? 8 : 16) & 0xf000) != 0x8000) throw new CommandError("--out must be a regular file or a new path.");
        return value.Trim();
    }
}
