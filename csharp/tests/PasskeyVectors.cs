using System.Text.Json;
using Udibo.OAuth2.Identity;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class PasskeyVectors
{
    [Fact]
    public void AuthenticatorBytes()
    {
        foreach (var row in JsonElement.Parse(Replay.Load("vectors", "passkey-authenticator-data.json")).GetProperty("cases").EnumerateArray())
        {
            var bytes = Convert.FromHexString(row.GetProperty("authenticator_data").GetString()!);
            var expected = row.GetProperty("expected").GetProperty("rust");
            if (expected.TryGetProperty("refused", out _)) Assert.Throws<FormatException>(() => AuthenticatorData.Parse(bytes));
            else Assert.Equal(expected.GetProperty("credential_public_key").GetString(), Convert.ToHexStringLower(AuthenticatorData.Parse(bytes).Credential!.PublicKey));
        }
    }

    [Fact]
    public void BoundedReader()
    {
        foreach (string input in new[] { "18", "1900", "1a", "1b", "1c", "c0", "9f", "5840", "9841", "a18000", "a201020103", "61ff", "f8", "fa00000000", "1817", "190001", "1a00000001", "1b0000000000000001", "1bffffffffffffffff", "62c2a3", string.Concat(Enumerable.Repeat("81", 18)) + "00" })
            Assert.Throws<FormatException>(() => new PasskeyCbor(Convert.FromHexString(input), true).Read());
        var map = PasskeyCbor.Map(Convert.FromHexString("a2616184f4f5f6f9ffff2040"), false);
        Assert.Equal(2, map.Count);
        Assert.Throws<FormatException>(() => PasskeyCbor.Map([0xa0, 0], false));
        var data = new byte[38];
        data[32] = 0x80;
        Assert.Throws<FormatException>(() => AuthenticatorData.Parse(data));
        data[^1] = 0xa0;
        Assert.Null(AuthenticatorData.Parse(data).Credential);
    }
}
