using System.Runtime.InteropServices;
using System.Data;
using System.Text.Json;
using System.Runtime.Serialization;
using Xunit;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using System.Text;
using System.Xml;

namespace Udibo.OAuth2.Tests;

public sealed class Credentials
{
    private static JsonDocument Load(string name) =>
        JsonDocument.Parse(Replay.Load("vectors", name));

    [Fact]
    public void RandomTokensStayWrappedUntilExplicitlyRead()
    {
        var generated = Secret.RandomToken();
        Assert.Equal(Secret.Placeholder, generated.ToString());
        Assert.Equal(32, System.Buffers.Text.Base64Url.DecodeFromChars(generated.Expose()).Length);
        Assert.Equal(16, System.Buffers.Text.Base64Url.DecodeFromChars(Secret.RandomToken(16).Expose()).Length);
        Assert.Throws<ArgumentOutOfRangeException>(() => Secret.RandomToken(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => Secret.RandomToken(65537));
        Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes(generated.Expose()))), generated.Sha256Hash());
    }

    [Fact]
    public void BasicVectors()
    {
        using var data = Load("basic-auth.json");
        var parse = data.RootElement.GetProperty("parse").EnumerateArray();
        Assert.NotEmpty(parse);
        foreach (var row in parse)
        {
            var auth = BasicAuth.ParseOrNull(row.GetProperty("header").GetString());
            var expected = row.GetProperty("credentials");
            if (expected.ValueKind == JsonValueKind.Null)
            {
                Assert.Null(auth);
                Assert.Equal(ErrorCode.InvalidClient, Assert.Throws<OAuth2Exception>(() => BasicAuth.Parse(row.GetProperty("header").GetString())).Code);
            }
            else
            {
                Assert.True(auth is not null, row.GetProperty("name").GetString());
                Assert.Equal(auth.Name, BasicAuth.Parse(row.GetProperty("header").GetString()).Name);
                Assert.Equal(expected.GetProperty("name").GetString(), auth.Name);
                Assert.Equal(expected.GetProperty("pass").GetString(), auth.Password.Expose());
            }
        }
        var encode = data.RootElement.GetProperty("encode").EnumerateArray();
        Assert.NotEmpty(encode);
        foreach (var row in encode)
        {
            var auth = new BasicAuth(row.GetProperty("client_id").GetString()!, new Secret(row.GetProperty("client_secret").GetString()!));
            Assert.Equal(row.GetProperty("header").GetString(), auth.Encode().Expose());
        }
    }

    [Fact]
    public void PkceVectors()
    {
        using var data = Load("pkce.json");
        var challenges = data.RootElement.GetProperty("challenges").EnumerateArray();
        Assert.NotEmpty(challenges);
        foreach (var row in challenges)
        {
            Assert.Equal("S256", row.GetProperty("method").GetString());
            var verifier = new Secret(row.GetProperty("verifier").GetString()!);
            string expected = row.GetProperty("challenge").GetString()!;
            Assert.Equal(expected, Pkce.Challenge(verifier));
            Assert.True(Pkce.Verify(verifier, expected));
            Assert.True(Pkce.Verify(verifier, expected, "S256"));
            Assert.False(Pkce.Verify(verifier, expected, "s256"));
            Assert.False(Pkce.Verify(verifier, expected + "="));
        }
        var verifiers = data.RootElement.GetProperty("verifiers").EnumerateArray();
        Assert.NotEmpty(verifiers);
        foreach (var row in verifiers)
        {
            var text = row.GetProperty("verifier").GetString()!;
            bool valid = row.GetProperty("valid").GetBoolean();
            Assert.Equal(valid, Pkce.IsValidVerifier(text));
            Assert.Equal(valid, Pkce.IsValidChallenge(text));
            if (!valid) Assert.Throws<ArgumentException>(() => Pkce.Challenge(new Secret(text)));
        }
        Assert.True(Pkce.IsValidVerifier(Pkce.GenerateVerifier().Expose()));
    }

    [Fact]
    public void SecretOutput()
    {
        const string marker = "private-value";
        var secret = new Secret(marker);
        Assert.Equal(Secret.Placeholder, $"{secret}");
        Assert.Equal(Secret.Placeholder, string.Format(System.Globalization.CultureInfo.InvariantCulture, "{0}", secret));
        Assert.Equal("\"[REDACTED]\"", JsonSerializer.Serialize<object>(secret));
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<Secret>("\"[REDACTED]\""));
        Assert.Throws<ArgumentException>(() => new Secret(Secret.Placeholder));
        Assert.False(new Secret("").Matches(new Secret("")));
        Assert.True(secret.Matches(new Secret(marker)));
        Assert.False(secret.Matches(new Secret("private-valuE")));
        using var stream = new MemoryStream();
        Assert.Throws<InvalidDataContractException>(() => new DataContractSerializer(typeof(Secret)).WriteObject(stream, secret));
        using var table = new DataTable { Locale = System.Globalization.CultureInfo.InvariantCulture };
        table.Columns.Add("credential", typeof(string));
        Assert.Equal(Secret.Placeholder, table.Rows.Add(secret)[0]);
        Assert.Empty(typeof(Secret).GetProperties());
    }

    [Fact]
    public void RefusesInvalidUnicode()
    {
        Assert.Throws<EncoderFallbackException>(() => new BasicAuth("\ud800", new Secret("valid")));
        Assert.Throws<EncoderFallbackException>(() => new Secret("\udc00"));
    }

    [Fact]
    public void StructuredLoggingAndBinaryOutput()
    {
        var secret = new Secret("private-value");
        var map = new Dictionary<string, object> { ["credential"] = secret };
        Assert.Equal("{\"credential\":\"[REDACTED]\"}", JsonSerializer.Serialize(map));
        using var output = new MemoryStream();
        using var writer = XmlDictionaryWriter.CreateBinaryWriter(output);
        Assert.Throws<InvalidDataContractException>(() => new DataContractSerializer(typeof(Secret)).WriteObject(writer, secret));
        var logger = new CaptureLogger();
        LogCredential(logger, secret);
        Assert.Equal("credential [REDACTED]", logger.Message);
        Assert.DoesNotContain("private-value", logger.State, StringComparison.Ordinal);
        Assert.Contains(Secret.Placeholder, logger.State, StringComparison.Ordinal);
    }

    private static readonly Action<ILogger, Secret, Exception?> WriteCredential =
        LoggerMessage.Define<Secret>(LogLevel.Information, new EventId(1), "credential {Credential}");

    private static void LogCredential(ILogger logger, Secret secret) => WriteCredential(logger, secret, null);

    private sealed class CaptureLogger : ILogger
    {
        internal string? Message { get; private set; }
        internal string? State { get; private set; }
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            Message = formatter(state, exception);
            State = JsonSerializer.Serialize((IReadOnlyList<KeyValuePair<string, object?>>)(object)state!);
        }
    }

    [Fact]
    public void DatabaseDriverRefusesWrapper()
    {
        if (OperatingSystem.IsLinux())
            NativeLibrary.SetDllImportResolver(typeof(SQLitePCL.SQLite3Provider_sqlite3).Assembly,
                (name, _, _) => name == "sqlite3" ? NativeLibrary.Load("libsqlite3.so.0") : IntPtr.Zero);
        SQLitePCL.raw.SetProvider(OperatingSystem.IsWindows()
            ? new SQLitePCL.SQLite3Provider_winsqlite3() : new SQLitePCL.SQLite3Provider_sqlite3());
        using var connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "SELECT $credential";
        command.Parameters.AddWithValue("$credential", new Secret("private-value"));
        Assert.Throws<InvalidOperationException>(() => command.ExecuteScalar());
    }
}
