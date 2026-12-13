using System.Text.Json;
using System.Text;
using SharpFuzz;
using Udibo.OAuth2;

if (args is ["--instrument", var path])
{
    if (!Fuzzer.Instrument(path, _ => true, Options.Value).Any()) throw new InvalidOperationException("No instrumented types.");
    return;
}

string target = Environment.GetEnvironmentVariable("UDIBO_FUZZ_TARGET") ?? throw new InvalidOperationException();
using var key = new ThreadLocal<JwsKey>(() => JwsKey.ImportPublic(JsonElement.Parse(File.ReadAllBytes("../conformance/vectors/jws.json"))
    .GetProperty("keys").GetProperty("es256-a")));
Fuzzer.LibFuzzer.Run(bytes =>
{
    string input = Encoding.UTF8.GetString(bytes);
    switch (target)
    {
        case "passkeys":
            try { _ = Udibo.OAuth2.Identity.AuthenticatorData.Parse(bytes); } catch (FormatException) { }
            try { _ = Udibo.OAuth2.Identity.PasskeyCbor.Map(bytes, false); } catch (FormatException) { }
            break;
        case "phc":
            if (input != Secret.Placeholder) _ = Udibo.OAuth2.Identity.PhcHash.Parse(new Secret(input));
            break;
        case "dpop":
            VerifyProofAsync(input).GetAwaiter().GetResult();
            break;
        case "redirect-uri":
            _ = RedirectUris.CheckPattern(input, PublicSuffixList.IsPublicSuffix);
            _ = RedirectUris.Match(["http://127.0.0.1/cb", "https://*.example.org/cb"], input, PublicSuffixList.IsPublicSuffix);
            break;
        case "form":
            _ = ProtocolText.DecodeForm(bytes);
            break;
        case "jws":
            if (input != Secret.Placeholder) _ = key.Value!.Verify(new(input), TimeProvider.System);
            break;
        case "scope":
            Scope scope;
            try { scope = Scope.Parse(input); }
            catch (FormatException) { return; }
            if (Scope.Parse(scope.ToString()) != scope) throw new InvalidOperationException("Scope round trip failed.");
            break;
        case "basic-auth":
            var auth = BasicAuth.ParseOrNull(input);
            if (auth == null) return;
            var copy = BasicAuth.ParseOrNull(auth.Encode().Expose());
            if (copy == null || !string.Equals(auth.Name, copy.Name, StringComparison.Ordinal)
                || !string.Equals(auth.Password.Expose(), copy.Password.Expose(), StringComparison.Ordinal))
                throw new InvalidOperationException("Basic credential round trip failed.");
            break;
        default: throw new InvalidOperationException("Unknown fuzz target.");
    }
});

static async Task VerifyProofAsync(string input)
{
    using var request = new HttpRequestMessage(HttpMethod.Get, "https://example.org/api");
    request.Headers.TryAddWithoutValidation("DPoP", input);
    var verifier = new DpopVerifier(new MemoryDpopReplayStore());
    try { _ = await verifier.VerifyAsync(request, new(HttpMethod.Get, request.RequestUri!)).ConfigureAwait(false); }
    catch (OAuth2Exception error) when (error.Code == ErrorCode.InvalidDPoPProof) { }
}
