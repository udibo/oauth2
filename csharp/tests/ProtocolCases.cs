using Udibo.OAuth2.Identity;
using System.Text;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace Udibo.OAuth2.Tests;

public sealed class ProtocolCases
{
    private static YamlNode Document(string spec)
    {
        var data = new YamlStream();
        using var reader = File.OpenText(Path.Combine(AppContext.BaseDirectory, "spec", spec));
        data.Load(reader);
        return Assert.Single(data.Documents).RootNode;
    }

    private static YamlSequenceNode Rows(string spec, string group)
    {
        var rows = (YamlSequenceNode)Document(spec)[group];
        Assert.NotEmpty(rows.Children);
        return rows;
    }

    private static JsonArray Cases(string name)
    {
        var cases = JsonNode.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", name)))!["cases"]!.AsArray();
        Assert.NotEmpty(cases);
        return cases;
    }

    [Fact]
    public void GrantTypes()
    {
        foreach (var row in Cases("grant-type.json"))
        {
            string value = (string)row!["value"]!;
            if (!(bool)row["valid"]!)
            {
                Assert.Throws<FormatException>(() => GrantType.Parse(value));
                continue;
            }
            GrantType grant = GrantType.Parse(value);
            Assert.Equal(value, grant.ToString());
            Assert.Equal((bool)row["known"]!, grant.IsKnown);
        }
    }

    [Fact]
    public void ErrorCatalog()
    {
        foreach (YamlNode row in Rows("errors.yaml", "errors").Children)
        {
            string text = row["code"].ToString();
            var code = ErrorCode.Parse(text);
            Assert.True(code.IsKnown);
            var candidate = new[] { "Set-Cookie", "Location", "Cache-Control", "Pragma", "WWW-Authenticate", "Retry-After", "DPoP-Nonce" };
            var error = new OAuth2Exception(code, new() { Headers = candidate.Select(name => KeyValuePair.Create(name, "value")) });
            Assert.Equal(text, error.Code.ToString());
            Assert.Equal(int.Parse(row["status"].ToString(), CultureInfo.InvariantCulture), error.Status);
            Assert.Equal(row["title"].ToString(), error.Title);
            Assert.Equal(row["default_description"].ToString(), error.Detail);
            var allowed = ((YamlMappingNode)Document("errors.yaml")["responses"]).Children.Values
                .SelectMany(response => ((YamlSequenceNode)response["headers"]).Children)
                .Select(header => header["name"].ToString()).Append("content-type")
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (((YamlMappingNode)row).Children.TryGetValue("headers", out var extra))
                allowed.AddRange(((YamlSequenceNode)extra).Children.Select(h => h.ToString()));
            Assert.Equal(allowed.Order(StringComparer.OrdinalIgnoreCase), error.Headers.Select(h => h.Key).Order(StringComparer.OrdinalIgnoreCase), StringComparer.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task ErrorResponses()
    {
        foreach (var row in Cases("error-responses.json"))
        {
            var error = new OAuth2Exception(ErrorCode.Parse((string)row!["code"]!), new()
            {
                Message = (string?)row["message"],
                ErrorUri = (string?)row["error_uri"],
                Extensions = row["extensions"]?.AsObject()
            });
            foreach (var format in new[] { "oauth2", "problem_details" })
            {
                using var response = format == "oauth2" ? error.ToOAuth2Response() : error.ToResponse();
                var expected = row[format]!;
                Assert.Equal((int)row["status"]!, (int)response.StatusCode);
                Assert.Equal((string?)expected["content_type"], Assert.Single(response.Content.Headers.NonValidated["Content-Type"]));
                var bytes = await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
                Assert.True(JsonNode.DeepEquals(expected["body"], JsonNode.Parse(bytes)), (string?)row["name"]);
            }
        }
    }

    [Fact]
    public void ExceptionBoundary()
    {
        var local = new OAuth2Exception(ErrorCode.InvalidGrant);
        Assert.Same(local, OAuth2Exception.FromException(local, TestContext.Current.CancellationToken));
        using var source = new CancellationTokenSource();
        source.Cancel();
        var cancelled = new OperationCanceledException(source.Token);
        Assert.Same(cancelled, Assert.Throws<OperationCanceledException>(() => OAuth2Exception.FromException(cancelled, source.Token)));
        var upstream = new UpstreamOAuth2Exception(ErrorCode.Parse("external_error"), "private", "/private", local);
        Assert.False(upstream.Code.IsKnown);
        Assert.Equal("/private", upstream.ErrorUri);
        foreach (var exception in new Exception[] { upstream, new AggregateException(local), new InvalidOperationException("failed", local), cancelled })
        {
            var error = OAuth2Exception.FromException(exception, TestContext.Current.CancellationToken);
            Assert.Equal(ErrorCode.ServerError, error.Code);
            Assert.Same(exception, error.InnerException);
            Assert.False(error.Expose);
        }
        Assert.Throws<ArgumentException>(() => new OAuth2Exception(upstream.Code));
        Assert.Throws<ArgumentException>(() => new OAuth2Exception(local.Code, new() { Extensions = new() { ["error"] = "other" } }));
    }

    [Fact]
    public void ExpiryRules()
    {
        foreach (YamlMappingNode row in Rows("expiry.yaml", "cases").Children)
        {
            DateTimeOffset Instant(string name) => DateTimeOffset.FromUnixTimeMilliseconds(long.Parse(row[name].ToString(), CultureInfo.InvariantCulture));
            var clock = new ManualClock(Instant("now_ms"));
            var skew = row.Children.TryGetValue("skew_seconds", out var seconds)
                ? TimeSpan.FromSeconds(int.Parse(seconds.ToString(), CultureInfo.InvariantCulture)) : TimeSpan.Zero;
            bool expected = bool.Parse(row["expired"].ToString());
            switch (row["kind"].ToString())
            {
                case "stored":
                    Assert.Equal(expected, Expiry.IsExpired(clock, Instant("expires_at_ms"), skew));
                    break;
                case "jwt":
                    JsonElement exp = default;
                    if (row.Children.TryGetValue("exp", out var node))
                        exp = ((YamlScalarNode)node).Style == YamlDotNet.Core.ScalarStyle.Plain
                            ? JsonElement.Parse(node.ToString()) : JsonSerializer.SerializeToElement(node.ToString());
                    bool required = !row.Children.TryGetValue("required", out var r) || bool.Parse(r.ToString());
                    Assert.Equal(expected, Expiry.IsJwtExpired(clock, exp, required, skew));
                    break;
                default: Assert.Fail("Unknown expiry case"); break;
            }
        }
    }

    [Fact]
    public void TextRules()
    {
        var vectors = JsonElement.Parse(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", "text.json")));
        var rules = Rows("text.yaml", "rules").Children.Cast<YamlMappingNode>().ToDictionary(row => row["id"].ToString());
        string[] expectedRules = { "text-whitespace", "identifier-kind", "email-fold", "form-decode", "non-negative-integer", "basic-credentials", "length-units" };
        Assert.Equal(expectedRules.Order(), rules.Keys.Order());
        Assert.Equal("basic-auth.json", rules["basic-credentials"]["vector"].ToString());
        Assert.Equal("identifiers", rules["text-whitespace"]["vector"].ToString());
        JsonElement.ArrayEnumerator Group(string id)
        {
            var cases = vectors.GetProperty(rules[id]["vector"].ToString()).EnumerateArray();
            Assert.NotEmpty(cases);
            return cases;
        }
        foreach (var row in Group("identifier-kind"))
        {
            var result = Identifiers.Classify(row.GetProperty("input").GetString()!);
            Assert.Equal(row.GetProperty("value").GetString(), result.Value);
            Assert.Equal(Enum.Parse<IdentifierKind>(row.GetProperty("kind").GetString()!, ignoreCase: true), result.Kind);
        }
        foreach (var row in Group("email-fold"))
            Assert.Equal(row.GetProperty("output").GetString(), Identifiers.FoldEmail(row.GetProperty("input").GetString()!));
        foreach (var row in Group("form-decode"))
        {
            var expected = row.GetProperty("pairs").EnumerateArray().Select(pair =>
                new KeyValuePair<string, string>(pair[0].GetString()!, pair[1].GetString()!));
            Assert.Equal(expected, ProtocolText.DecodeForm(Encoding.UTF8.GetBytes(row.GetProperty("body").GetString()!)));
        }
        foreach (var row in Group("non-negative-integer"))
        {
            var value = row.GetProperty("value");
            Assert.Equal(value.ValueKind == JsonValueKind.Null ? null : value.GetInt64(),
                ProtocolText.ParseNonNegativeInteger(row.GetProperty("input").GetString()!));
        }
    }
    [Fact]
    public void RefuseMalformedUtf16()
    {
        Assert.Throws<EncoderFallbackException>(() => Identifiers.FoldEmail("\ud800"));
        Assert.Throws<EncoderFallbackException>(() => Identifiers.Classify("\udfff"));
    }
}

public sealed class ValueTypes
{
    [Fact]
    public void DefaultStructsAreNotRecognized()
    {
        Assert.False(default(GrantType).IsKnown);
        Assert.False(default(ErrorCode).IsKnown);
        Assert.False(default(TokenTypeHint).IsKnown);
        Assert.False(default(ResponseType).IsKnown);
        Assert.False(default(Presence<int>).IsPresent);
        Assert.Equal("Absent", Presence<int>.Absent.ToString());
        Assert.Throws<InvalidOperationException>(() => Presence<int>.Absent.Value);
        Assert.True(Presence<int>.Null.IsPresent);
        Assert.False(Presence<int>.Null.HasValue);
        Assert.Equal(0, Presence<int>.FromValue(0).Value);
        Assert.Throws<ArgumentNullException>(() => Presence<string>.FromValue(null!));
    }

    [Fact]
    public void NamedRecordMembers()
    {
        foreach (var hint in new[] { TokenTypeHint.AccessToken, TokenTypeHint.RefreshToken })
        {
            Assert.Equal(hint, TokenTypeHint.Parse(hint.ToString()));
            Assert.True(hint.IsKnown);
        }
        foreach (var response in new[] { ResponseType.Code, ResponseType.Token, ResponseType.IdToken, ResponseType.None })
        {
            Assert.Equal(response, ResponseType.Parse(response.ToString()));
            Assert.True(response.IsKnown);
        }
        Assert.Throws<FormatException>(() => ResponseType.Parse(" "));
        Assert.Throws<FormatException>(() => TokenTypeHint.Parse(""));
    }
}

public sealed class JsonValues
{
    [Fact]
    public void WireRoundTrips()
    {
        static void RoundTrip<T>(T value) where T : struct
        {
            var text = JsonSerializer.Serialize(value);
            Assert.Equal(JsonSerializer.Serialize(value.ToString()), text);
            Assert.Equal(value, JsonSerializer.Deserialize<T>(text));
            Assert.Throws<JsonException>(() => JsonSerializer.Serialize(default(T)));
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<T>("{}"));
            Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<T>("\"\""));
        }
        RoundTrip(GrantType.Parse("urn:custom"));
        RoundTrip(ErrorCode.Parse("extension code"));
        RoundTrip(ResponseType.Parse("custom code"));
        RoundTrip(TokenTypeHint.Parse("extension"));
        Assert.Throws<FormatException>(() => ErrorCode.Parse("a\\b"));
        Assert.Throws<FormatException>(() => ErrorCode.Parse("a\"b"));
    }

    [Fact]
    public void RejectsCaseInsensitiveObjectsBeforeAccess()
    {
        var parent = new JsonObject(new JsonNodeOptions { PropertyNameCaseInsensitive = true }) { ["MaxAge"] = 10 };
        Assert.Throws<ArgumentException>(() => PresenceJson.Read(parent, "maxAge", TestMetadata.Default.Int32));
        Assert.Throws<ArgumentException>(() => PresenceJson.Write(parent, "maxAge", Presence<int>.Absent, TestMetadata.Default.Int32));
        Assert.Equal(10, (int)parent["MaxAge"]!);
    }

    [Fact]
    public void PresenceRoundTrips()
    {
        var obj = new JsonObject();
        foreach (var field in new[] { Presence<int>.FromValue(0), Presence<int>.Null, Presence<int>.Absent })
        {
            PresenceJson.Write(obj, "field", field, TestMetadata.Default.Int32);
            Assert.Equal(field.IsPresent, obj.ContainsKey("field"));
            Assert.Equal(field, PresenceJson.Read(obj, "field", TestMetadata.Default.Int32));
        }
    }
}

[System.Text.Json.Serialization.JsonSerializable(typeof(int))]
internal sealed partial class TestMetadata : System.Text.Json.Serialization.JsonSerializerContext;
