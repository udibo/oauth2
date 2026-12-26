#:property PublishAot=false
#:project ../src/Udibo.OAuth2.Testing/Udibo.OAuth2.Testing.csproj
using System.Buffers.Text;
using System.Diagnostics;
using System.Net.Http.Headers;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2;
using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Identity;

if (args is ["load"])
{
    var clock = Stopwatch.StartNew();
    Assembly.Load("Udibo.OAuth2").GetType("Udibo.OAuth2.ResourceServer`2", true);
    Console.WriteLine(clock.Elapsed.TotalNanoseconds);
    return;
}
await Bench.Run(args).ConfigureAwait(false);

sealed record App(string Id) : IClient
{
    public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.AuthorizationCode, GrantType.RefreshToken, GrantType.ClientCredentials };
}
sealed record User(string Id) : IUser;
sealed class Keys(string json) : HttpMessageHandler
{
    public int Calls;
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref Calls);
        return Task.FromResult(new HttpResponseMessage() { Content = new StringContent(json, Encoding.UTF8, "application/json") });
    }
}

static class Bench
{
    const string Iss = "https://auth.example.com", Api = "https://api.example.com";
    static readonly App Client = new("client-1");
    static readonly User Person = new("user-1");
    static string Fresh() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
    static void Check(bool ok) { if (!ok) throw new InvalidOperationException("Unexpected benchmark result"); }
    static async Task<double> Grant(string name, int n)
    {
        var fixture = new MemoryAuthorizationServer<App, User>(new() { Issuer = new Uri(Iss), Clients = [(Client, new("secret"), Person.Id)], Users = [(Person, "bench", new("password"))] });
        var requests = new HttpRequestMessage[n];
        for (int i = 0; i < n; i++)
        {
            var value = Fresh();
            var form = new Dictionary<string, string> { { "grant_type", "client_credentials" } };
            if (name == "code")
            {
                var verifier = Fresh();
                await fixture.Codes.SaveAsync(new(new(value), DateTimeOffset.UtcNow.AddMinutes(10), Client, Person) { Challenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))), ChallengeMethod = "S256" }).ConfigureAwait(false);
                form = new() { { "grant_type", "authorization_code" }, { "code", value }, { "code_verifier", verifier } };
            }
            else if (name == "refresh")
            {
                await fixture.Tokens.SaveRefreshTokenAsync(new(new(new(Fresh()), Client, Person), new(value)) { FamilyId = Fresh(), FamilyCreatedAt = DateTimeOffset.UtcNow }).ConfigureAwait(false);
                form = new() { { "grant_type", "refresh_token" }, { "refresh_token", value } };
            }
            var req = new HttpRequestMessage(HttpMethod.Post, Iss + "/token") { Content = new FormUrlEncodedContent(form) };
            req.Headers.Authorization = new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes("client-1:secret")));
            requests[i] = req;
        }
        var t = Stopwatch.StartNew();
        foreach (var request in requests)
        {
            using var response = await fixture.Server.HandleTokenRequestAsync(request).ConfigureAwait(false);
            Check(response.StatusCode == System.Net.HttpStatusCode.OK);
        }
        t.Stop();
        foreach (var request in requests) request.Dispose();
        return t.Elapsed.TotalNanoseconds / n;
    }
    static async Task<double> Batch(string name, int n)
    {
        if (name is "code" or "refresh" or "credentials") return await Grant(name, n).ConfigureAwait(false);
        if (name == "password")
        {
            var hasher = new PasswordIdentityService();
            var t = Stopwatch.StartNew();
            for (int i = 0; i < n; i++) await hasher.HashAsync(new("benchmark")).ConfigureAwait(false);
            return t.Elapsed.TotalNanoseconds / n;
        }
        if (name == "cookie")
        {
            using var store = new EncryptedCookieSessionStore(new(Fresh()));
            var cookie = await store.CreateAsync(new SessionData(new(new("access"), TokenScheme.Bearer), DateTimeOffset.UtcNow) { RefreshToken = new("refresh"), User = new JsonObject { ["sub"] = Person.Id } }).ConfigureAwait(false);
            var t = Stopwatch.StartNew();
            for (int i = 0; i < n; i++) await store.UpdateAsync(cookie, await store.ReadAsync(cookie).ConfigureAwait(false) ?? throw new InvalidOperationException()).ConfigureAwait(false);
            return t.Elapsed.TotalNanoseconds / n;
        }
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var point = key.ExportParameters(false).Q;
        var jwk = new { kty = "EC", crv = "P-256", x = Base64Url.EncodeToString(point.X!), y = Base64Url.EncodeToString(point.Y!), kid = "key", alg = "ES256" };
        using var proof = DpopKey.Generate();
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new JsonObject { ["iss"] = Iss, ["aud"] = Api, ["sub"] = Person.Id, ["client_id"] = Client.Id, ["iat"] = now - 60, ["exp"] = now + (name == "expired" ? -45 : 3600), ["jti"] = "token-1", ["scope"] = "read write" };
        if (name == "dpop") claims["cnf"] = new JsonObject { ["jkt"] = proof.Thumbprint };
        var header = JsonSerializer.SerializeToUtf8Bytes(new { typ = "at+jwt", alg = "ES256", kid = "key" });
        var input = Base64Url.EncodeToString(header) + "." + Base64Url.EncodeToString(JsonSerializer.SerializeToUtf8Bytes(claims));
        var bytes = Encoding.ASCII.GetBytes(input);
        var signature = key.SignData(bytes, HashAlgorithmName.SHA256);
        if (name == "signature")
        {
            var t = Stopwatch.StartNew();
            for (int i = 0; i < n; i++) Check(key.VerifyData(bytes, signature, HashAlgorithmName.SHA256));
            return t.Elapsed.TotalNanoseconds / n;
        }
        var token = input + "." + Base64Url.EncodeToString(signature);
        using var handler = new Keys(JsonSerializer.Serialize(new { keys = new[] { jwk } }));
        using var http = new HttpClient(handler, false);
        var reader = new JwksTokenReader<App, User>(new() { Issuer = new(Iss), Audience = Api, TrustedHttpClient = http, Jwks = new(Iss + "/jwks") }, new() { GetClientAsync = (_, _) => Task.FromResult<App?>(Client), GetUserAsync = (_, _) => Task.FromResult<User?>(Person) });
        await reader.GetTokenAsync(token).ConfigureAwait(false);
        var server = new ResourceServer<App, User>(reader, new() { PublicOrigin = new(Api), ProofVerifier = name == "dpop" ? new DpopVerifier(new MemoryDpopReplayStore()) : null });
        var requests = new HttpRequestMessage[n];
        for (int i = 0; i < n; i++)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, Api + "/");
            if (name == "dpop")
            {
                request.Headers.Authorization = new("DPoP", token);
                request.Headers.Add("DPoP", proof.CreateProof(new(HttpMethod.Get, new Uri(Api + "/")) { AccessToken = new(token) }).Expose());
            }
            else if (name != "missing") request.Headers.Authorization = new("Bearer", name == "broken" ? "broken" : token);
            requests[i] = request;
        }
        ErrorCode? expected = name switch { "missing" => ErrorCode.AccessDenied, "broken" or "expired" => ErrorCode.InvalidToken, _ => null };
        if (name == "memory")
        {
            for (int i = -10000; i <= 100000; i++)
            {
                if (i >= 0 && i % 10000 == 0) Console.WriteLine($"{i} {GC.GetTotalMemory(true)}");
                if (i < 100000) await server.AuthenticateAsync(requests[0]).ConfigureAwait(false);
            }
            Check(handler.Calls == 1);
            requests[0].Dispose();
            return 0;
        }
        var timer = Stopwatch.StartNew();
        foreach (var request in requests)
        {
            try { await server.AuthenticateAsync(request).ConfigureAwait(false); Check(expected == null); }
            catch (OAuth2Exception e) when (e.Code == expected) { }
        }
        timer.Stop();
        Check(handler.Calls == 1);
        foreach (var request in requests) request.Dispose();
        return timer.Elapsed.TotalNanoseconds / n;
    }
    internal static async Task Run(string[] args)
    {
        string[] cases = "bearer signature dpop code refresh credentials cookie missing broken expired password memory".Split(' ');
        foreach (var name in args.Length == 0 ? cases : args)
        {
            Check(cases.Contains(name));
            if (name == "memory") { await Batch(name, 1).ConfigureAwait(false); continue; }
            if (Environment.GetEnvironmentVariable("SMOKE") != null) { Console.WriteLine(name); await Batch(name, 2).ConfigureAwait(false); continue; }
            int n = name switch { "password" => 2, "missing" or "broken" => 10000, "dpop" => 500, _ => 1500 };
            await Batch(name, n).ConfigureAwait(false);
            double last = await Batch(name, n).ConfigureAwait(false);
            for (int i = 0; i < 35; i++)
            {
                double ns = await Batch(name, n).ConfigureAwait(false);
                Console.WriteLine($"{name} {last} {ns}");
                if (Math.Abs(ns / last - 1) < 0.05) { Console.WriteLine($"mean {name} {2e9 / (ns + last)}"); break; }
                last = ns;
                if (i == 34) throw new InvalidOperationException("unstable " + name);
            }
        }
    }
}
