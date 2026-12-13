using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class IdTokenConfiguration
{
    [Fact]
    public void RejectMalformedProtectedHeaders()
    {
        var algorithms = new HashSet<string>(StringComparer.Ordinal) { "ES256" };
        foreach (var text in new[] { "invalid", "*.a.b", "ew.a.b", "e30.a.b", "ew.e30.AA", "e30.e30.AA", "e30.W10.AA" })
            Assert.Throws<UpstreamOAuth2Exception>(() => IdTokenValidation.Header(new(text), algorithms));
    }

    [Fact]
    public void PlatformKeySelectionAndClaimTypes()
    {
        var jwk = JsonElement.Parse(Replay.Load("vectors", "jws.json")).GetProperty("keys").GetProperty("es256-a");
        using var signer = JwsKey.ImportPrivate(new(jwk.GetRawText()));
        var config = JsonNode.Parse(jwk.GetRawText())!.AsObject();
        config.Remove("d");
        config["kid"] = "one";
        var set = JsonElement.Parse("[null," + config.ToJsonString() + "]");
        var algorithms = new HashSet<string>(StringComparer.Ordinal) { "ES256" };
        var check = new IdTokenValidation("issuer", "client", new ManualClock(DateTimeOffset.UnixEpoch));
        var header = JsonElement.Parse("""{"alg":"ES256","kid":"one","typ":"JWT"}""");
        var claims = JsonElement.Parse("""{"iss":"issuer","sub":"user","aud":["client","other"],"azp":"client","iat":0,"exp":100,"nonce":"bound"}""");
        var signed = signer.Sign(header, claims);
        Assert.Equal("user", check.Verify(signed, set, algorithms, new("bound"), claims).GetProperty("sub").GetString());
        Assert.Throws<UpstreamOAuth2Exception>(() => check.Verify(signed, set, algorithms, new("other")));
        Assert.Throws<UpstreamOAuth2Exception>(() => check.Verify(signed, set, algorithms, original: JsonElement.Parse("{}")));
        Assert.Throws<UpstreamOAuth2Exception>(() => check.Verify(signed, JsonElement.Parse("[]"), algorithms));
        Assert.Throws<UpstreamOAuth2Exception>(() => check.Verify(signed, JsonElement.Parse("""[{"kid":"one","kty":"EC","crv":"P-256"}]"""), algorithms));
        foreach (var change in new[] { """{"iat":"0"}""", """{"nbf":121}""", """{"aud":null}""", """{"aud":[null,"client"]}""", """{"azp":false}""", """{"exp":null}""", """{"sub":""}""" })
        {
            var data = JsonNode.Parse(claims.GetRawText())!;
            foreach (var field in JsonNode.Parse(change)!.AsObject()) data[field.Key] = field.Value?.DeepClone();
            var token = signer.Sign(header, JsonElement.Parse(data.ToJsonString()));
            Assert.Throws<UpstreamOAuth2Exception>(() => check.Verify(token, set, algorithms));
        }
    }
}
