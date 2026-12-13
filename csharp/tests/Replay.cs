using System.Security.Cryptography;
using Xunit;

namespace Udibo.OAuth2.Tests;

internal static class Replay
{
    private static readonly Lock Gate = new();

    internal static byte[] Load(string folder, string file)
    {
        var bytes = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, folder, file));
        if (Environment.GetEnvironmentVariable("UDIBO_REPLAY_REPORT") is { Length: > 0 } report)
        {
            var test = TestContext.Current.Test ?? throw new InvalidOperationException("Replay outside a test.");
            string digest = Convert.ToHexStringLower(SHA256.HashData(bytes));
            lock (Gate) File.AppendAllText(report, $"{test.TestDisplayName}\t{folder}/{file}\t{digest}\n");
        }
        return bytes;
    }
}
