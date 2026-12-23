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
    [Fact]
    public void ScopeChecks()
    {
        var users = new MemoryUserService<AppUser>();
        var clients = new MemoryClientService<AppClient, AppUser>(users);
        var store = new MemoryTokenStore<AppClient, AppUser>(clients, users);
        var containment = new ResourceServer<AppClient, AppUser>(store);
        var always = new ResourceServer<AppClient, AppUser>(store, new() { ScopeSatisfies = (_, _) => true });
        foreach (YamlMappingNode row in Rows("scope.yaml", "cases").Children)
        {
            var server = row["predicate"].ToString() switch
            {
                "containment" => containment,
                "always" => always,
                _ => throw new InvalidDataException("Unknown shared scope predicate.")
            };
            var granted = row.Children.TryGetValue("granted", out var value) ? Scope.Parse(value.ToString()) : null;
            Assert.Equal(bool.Parse(row["satisfied"].ToString()), server.ScopeSatisfies(granted, Scope.Parse(row["required"].ToString())));
        }
    }

    [Fact]
    public void PresenceForms()
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (YamlMappingNode field in Rows("presence.yaml", "fields").Children)
        {
            Assert.True(names.Add(field["name"].ToString()));
            foreach (string shape in new[] { "absent", "null", "value" })
            {
                Assert.False(string.IsNullOrWhiteSpace(field[shape].ToString()));
                switch (field["name"].ToString())
                {
                    case "auth-request-max-age":
                        var age = shape switch { "absent" => Presence<long>.Absent, "null" => Presence<long>.Null, _ => Presence<long>.FromValue(0) };
                        var request = new AuthRequestRecord(Pkce.GenerateVerifier(), DateTimeOffset.UnixEpoch) { MaxAge = age };
                        var stored = request.ToStored().ExposeJson();
                        Assert.Equal(shape != "absent", stored.ContainsKey("maxAge"));
                        Assert.Equal(age, StoredAuthRequestRecord.FromJson(stored).Restore().MaxAge);
                        break;
                    case "passkey-assertion-user-handle":
                        var json = shape switch { "absent" => "{}", "null" => """{"userHandle":null}""", _ => """{"userHandle":"YQ"}""" };
                        var handle = JsonElement.Parse(json).Field("userHandle");
                        Assert.Equal(shape switch { "absent" => JsonValueKind.Undefined, "null" => JsonValueKind.Null, _ => JsonValueKind.String }, handle.ValueKind);
                        break;
                    default: throw new InvalidDataException("Unknown presence field.");
                }
            }
        }
        Assert.Equal(2, names.Count);
    }

    [Fact]
    public void BrowserDefaults()
    {
        var options = new BffOptions
        {
            Origin = new("https://app.example"),
            Issuer = new("https://issuer.example"),
            ClientId = "app",
            Sessions = new MemorySessionStore(),
            Pending = new MemoryAuthRequestStorage(shared: true)
        };
        var bff = new Bff(options);
        var expected = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["login_path"] = bff.Paths.Login,
            ["callback_path"] = bff.Paths.Callback,
            ["session_path"] = bff.Paths.Session,
            ["logout_path"] = bff.Paths.Logout,
            ["backchannel_path"] = bff.Paths.Backchannel,
            ["session_cookie"] = options.Cookie.Resolve("oauth2_session"),
            ["login_state_cookie"] = bff.LoginCookie.Resolve("oauth2_login_state"),
            ["session_cookie_same_site"] = options.Cookie.SameSite.ToString(),
            ["login_state_cookie_same_site"] = bff.LoginCookie.SameSite.ToString(),
            ["csrf_enabled"] = options.CsrfEnabled ? "true" : "false",
            ["csrf_header"] = options.CsrfHeader,
            ["rp_initiated_logout"] = options.RpInitiatedLogout ? "true" : "false",
            ["backchannel_logout"] = bff.BackchannelEnabled ? "true" : "false"
        };
        foreach (var row in Rows("bff.yaml", "defaults").Children)
        {
            Assert.True(expected.Remove(row["name"].ToString(), out var actual));
            Assert.Equal(row["value"].ToString(), actual);
        }
        Assert.Empty(expected);
        Assert.Null(bff.ProxyPrefix);
        Assert.Throws<ArgumentException>(() => new Bff(options with { Paths = new() { Login = "/auth/session" } }));
        Assert.Throws<ArgumentException>(() => new Bff(options with { Proxy = new() { Prefix = "/auth", Upstream = options.Origin } }));
    }
    [Fact]
    public async Task PasskeyPolicy()
    {
        var ct = TestContext.Current.CancellationToken;
        var options = new PasskeyServiceOptions { Store = new MemoryPasskeyStore(), Challenges = new MemoryPasskeyChallengeStore() };
        var service = new PasskeyService(options);
        var rp = new PasskeyRelyingParty("example.com", "Test", ["https://example.com"]);
        var registration = await service.StartRegistrationAsync(rp, new(new string('a', 64), "User"), ct);
        var authentication = await service.StartAuthenticationAsync(rp, cancellationToken: ct);
        var selection = registration.Options["authenticatorSelection"]!;
        var defaults = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["challenge_ttl"] = (registration.Options["timeout"]!.GetValue<int>() / 1000).ToString(CultureInfo.InvariantCulture),
            ["max_passkeys_per_user"] = service.MaxPasskeysPerUser.ToString(CultureInfo.InvariantCulture),
            ["max_user_handle_bytes"] = System.Buffers.Text.Base64Url.DecodeFromChars(registration.Options["user"]!["id"]!.ToString()).Length.ToString(CultureInfo.InvariantCulture),
            ["max_name_length"] = PasskeyService.MaxNameLength.ToString(CultureInfo.InvariantCulture),
            ["resident_key"] = selection["residentKey"]!.ToString(),
            ["registration_user_verification"] = selection["userVerification"]!.ToString(),
            ["authentication_user_verification"] = authentication.Options["userVerification"]!.ToString(),
            ["attestation"] = registration.Options["attestation"]!.ToString()
        };
        foreach (var row in Rows("passkeys.yaml", "defaults").Children)
        {
            Assert.True(defaults.Remove(row["name"].ToString(), out string? actual));
            Assert.Equal(row["value"].ToString(), actual);
        }
        Assert.Empty(defaults);
        await Assert.ThrowsAsync<ArgumentException>(() => service.StartRegistrationAsync(rp, new(new string('a', 65), "User"), ct));
        var algorithms = Document("passkeys.yaml")["algorithms"];
        Assert.Equal(((YamlSequenceNode)algorithms["default"]).Children.Select(v => v.ToString()), options.Algorithms.Select(v => v.ToString()));
        var opted = ((YamlSequenceNode)algorithms["opt_in"]).Children.Select(v => v.ToString().Replace("-", "", StringComparison.Ordinal).ToUpperInvariant()).ToHashSet(StringComparer.Ordinal);
        Assert.True(opted.SetEquals(Enum.GetValues<PasskeyAlgorithm>().Except(options.Algorithms).Select(v => v.ToString().ToUpperInvariant())));
        var vectors = JsonElement.Parse(Replay.Load("vectors", "passkey-ceremonies.json")).GetProperty("cases").EnumerateArray().Select(x => x.GetProperty("name").GetString()).ToHashSet(StringComparer.Ordinal);
        foreach (YamlMappingNode rule in Rows("passkeys.yaml", "rules").Children)
            if (rule.Children.TryGetValue("vectors", out var list)) foreach (var id in ((YamlSequenceNode)list).Children) Assert.Contains(id.ToString(), vectors);
    }
    [Fact]
    public void IdentityCatalog()
    {
        var defaults = typeof(IdentityDefaults).GetFields(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)
            .ToDictionary(p => JsonNamingPolicy.SnakeCaseLower.ConvertName(p.Name), p => Convert.ToString(p.GetRawConstantValue(), CultureInfo.InvariantCulture));
        foreach (var row in Rows("identity.yaml", "defaults").Children)
        {
            Assert.True(defaults.Remove(row["name"].ToString(), out var value));
            Assert.Equal(row["value"].ToString(), value);
        }
        Assert.Empty(defaults);
        foreach (var failure in Enum.GetValues<ExternalAuthErrorCode>())
        {
            var message = new ExternalAuthException("example", failure).Message;
            Assert.Equal(message, new ExternalAuthException(new string('x', IdentityDefaults.ProviderTextMaxChars + 1), failure).Message);
            Assert.True(message.Length <= IdentityDefaults.ProviderTextMaxChars);
        }
        var codes = Enum.GetValues<IdentityErrorCode>().ToDictionary(IdentityException.Name);
        foreach (var row in Rows("identity.yaml", "errors").Children)
        {
            var name = row["code"].ToString();
            Assert.True(codes.Remove(name, out var code));
            var required = row["retry_after"].ToString() == "required";
            var error = new IdentityException(code, required ? TimeSpan.FromTicks(1) : null);
            Assert.Equal(name, error.WireCode);
            Assert.Equal(name, error.Message);
            Assert.Equal(row["status"].ToString(), error.Status.ToString(CultureInfo.InvariantCulture));
            Assert.Equal(required, error.RetryAfter.HasValue);
            Assert.Throws<ArgumentException>(() => new IdentityException(code, required ? null : TimeSpan.FromSeconds(1)));
        }
        Assert.Empty(codes);
        Assert.Throws<ArgumentOutOfRangeException>(() => IdentityException.Name((IdentityErrorCode)99));
        Assert.Throws<ArgumentOutOfRangeException>(() => IdentityException.StatusFor((IdentityErrorCode)99));
    }

    [Fact]
    public void DefaultValues()
    {
        var defaults = typeof(ProtocolDefaults).GetProperties(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)
            .ToDictionary(p => JsonNamingPolicy.SnakeCaseLower.ConvertName(p.Name), p => Convert.ToString(p.GetValue(null), CultureInfo.InvariantCulture));
        foreach (var row in Rows("defaults.yaml", "defaults").Children)
        {
            Assert.True(defaults.Remove(row["name"].ToString(), out var value));
            Assert.Equal(row["value"].ToString(), value);
        }
        Assert.Empty(defaults);
    }

    private sealed record AppClient(string Id) : IClient;
    private sealed record AppUser(string Id) : IUser;

    [Fact]
    public void DefaultInterfaces()
    {
        IClient client = new AppClient("c");
        IUser user = new AppUser("u");
        Assert.Null(user.Username);
        Assert.Empty(client.Grants);
        Assert.Empty(client.RedirectUris);
        Assert.Empty(client.PostLogoutRedirectUris);
        Assert.False(client.DPoPBoundAccessTokens);
        Assert.Equal(AccessTokenFormat.Jwt, client.AccessTokenFormat);
        Assert.Null(client.IdTokenSignedResponseAlgorithm);
        Assert.Null(client.AccessTokenSignedResponseAlgorithm);
        Assert.Equal(user.Id, Subjects.Resolve(client, user));
        Assert.Equal(client.Id, Subjects.Resolve(client, null));
        Assert.Throws<ArgumentException>(() => Subjects.Resolve(client, new AppUser(client.Id)));
        Assert.Throws<ArgumentException>(() => Subjects.Resolve(client, new AppUser("")));
        Assert.Throws<ArgumentException>(() => Subjects.Resolve(new AppClient(""), user));
        Assert.Throws<EncoderFallbackException>(() => Subjects.Resolve(new AppClient("\ud800"), user));
    }

    [Fact]
    public async Task FixedAnswersAsync()
    {
        var token = TestContext.Current.CancellationToken;
        using var request = new HttpRequestMessage();
        var refusal = new OAuth2Exception(ErrorCode.InvalidScope, new() { Message = "private", ErrorUri = "/private" });
        using var noHeader = EndpointFailure.Respond(FixedAnswer.ClientAuthentication, refusal, request, cancellationToken: token);
        Assert.Empty(noHeader.Headers.WwwAuthenticate);
        request.Headers.TryAddWithoutValidation("Authorization", "Basic abc");
        var headers = (YamlSequenceNode)Document("errors.yaml")["responses"]["client_authenticated"]["headers"];
        foreach (var answer in Enum.GetValues<FixedAnswer>())
        {
            using var response = EndpointFailure.Respond(answer, refusal, request, cancellationToken: token);
            string body = await response.Content.ReadAsStringAsync(token);
            Assert.DoesNotContain("private", body, StringComparison.Ordinal);
            Assert.Null(response.Headers.Location);
            if (answer == FixedAnswer.Revocation) Assert.Empty(body);
            else if (answer == FixedAnswer.Introspection) Assert.Equal("""{"active":false}""", body);
            else
            {
                var code = answer == FixedAnswer.InvalidGrant ? ErrorCode.InvalidGrant : ErrorCode.InvalidClient;
                Assert.Equal(code.ToString(), JsonElement.Parse(body).GetProperty("error").GetString());
            }
            if (answer is not (FixedAnswer.AuthorizationClientLookup or FixedAnswer.Revocation))
                foreach (YamlMappingNode h in headers.Children)
                    if (!h.Children.ContainsKey("when") || (int)response.StatusCode == 401)
                        Assert.Equal(h["value"].ToString().Replace("{realm}", ProtocolDefaults.Realm, StringComparison.Ordinal),
                            Assert.Single(response.Headers.GetValues(h["name"].ToString())));
            using var failure = EndpointFailure.Respond(answer, new AggregateException(refusal), request, cancellationToken: token);
            Assert.Equal(500, (int)failure.StatusCode);
        }
        Assert.Throws<ArgumentException>(() => EndpointFailure.Respond(FixedAnswer.ClientAuthentication, refusal, request, "\n", token));
        using var source = new CancellationTokenSource();
        await source.CancelAsync();
        Assert.Throws<OperationCanceledException>(() => EndpointFailure.Respond(FixedAnswer.Revocation, new OperationCanceledException(source.Token), request, cancellationToken: source.Token));
    }
    [Fact]
    public void EndpointDefinitions()
    {
        var table = ServerEndpoint.All.ToDictionary(e => e.Name, StringComparer.Ordinal);
        foreach (YamlMappingNode row in Rows("endpoints.yaml", "endpoints").Children)
        {
            Assert.True(table.Remove(row["key"].ToString(), out var endpoint));
            Assert.Equal(row["path"].ToString(), endpoint.Path);
            Assert.Equal(((YamlSequenceNode)row["methods"]).Children.Select(x => x.ToString()), endpoint.Methods);
            Assert.Equal(row.Children.TryGetValue("metadata_field", out var field) ? field.ToString() : null, endpoint.MetadataField);
            using var refused = endpoint.Refusal();
            Assert.Equal(System.Net.HttpStatusCode.MethodNotAllowed, refused.StatusCode);
            Assert.Equal(endpoint.Methods, refused.Content.Headers.Allow);
        }
        Assert.Empty(table);
    }

    [Fact]
    public async Task MetadataFields()
    {
        var ct = TestContext.Current.CancellationToken;
        var spec = Document("metadata.yaml");
        var conditions = ((YamlSequenceNode)spec["conditions"]).Children.Select(x => x["name"].ToString()).ToArray();
        var keys = new SigningKeys([SigningKey.Generate()]);
        var users = new MemoryUserService<AppUser>();
        var clients = new MemoryClientService<AppClient, AppUser>(users);
        var codes = new MemoryAuthorizationCodeService<AppClient, AppUser>(clients, users);
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var proof = new DpopVerifier(new MemoryDpopReplayStore(clock), clock);
        var issuer = new Uri("https://issuer.example/path");
        var token = new Uri("https://token.example/exchange");
        foreach (var disabled in conditions.Append("all").Append("none"))
        {
            bool Enabled(string name) => disabled != "all" && disabled != name;
            bool code = Enabled("authorization_code_grant") && Enabled("challenge_methods");
            var services = new AuthorizationServices<AppClient, AppUser>
            {
                Clients = clients,
                Codes = codes,
                Tokens = new MemoryTokenStore<AppClient, AppUser>(clients, users, clock, codes),
                Generator = new OpaqueTokenGenerator<AppClient, AppUser>(),
                Policy = new DefaultTokenPolicy<AppClient, AppUser>(clock),
                Issuer = issuer,
                SigningKeys = Enabled("signing_keys") ? keys : null,
                ClaimsSupported = Enabled("claims_supported") ? ["sub"] : null,
                Endpoints = new() { Token = token, DeviceAuthorization = Enabled("device_authorization") ? new Uri("https://device.example/code") : null }
            };
            var server = new AuthorizationServer<AppClient, AppUser>(new()
            {
                Services = services,
                AuthorizationCode = code ? new() : null,
                RefreshToken = new(),
                ClientCredentials = new(),
                Clock = clock,
                ScopesSupported = Enabled("scopes_supported") ? Scope.Parse("openid read") : null,
                AcrValuesSupported = Enabled("acr_values") ? ["verified"] : [],
                EndSessionAsync = Enabled("end_session") ? (_, _) => Task.FromResult(new EndSessionResult()) : null,
                ProofVerifier = Enabled("dpop") ? proof : null
            });
            using var request = new HttpRequestMessage(HttpMethod.Get, issuer);
            using var response = await server.HandleOidcMetadataRequestAsync(request, ct);
            Assert.Equal(services.SigningKeys == null ? System.Net.HttpStatusCode.NotFound : System.Net.HttpStatusCode.OK, response.StatusCode);
            var metadata = server.Metadata(services);
            Assert.Equal(token.OriginalString, (string?)metadata["token_endpoint"]);
            Assert.Equal(issuer.OriginalString + ServerEndpoint.Authorization.Path, (string?)metadata["authorization_endpoint"]);
            var installed = new HashSet<string> { "refresh_token", "client_credentials" };
            if (code) installed.Add("authorization_code");
            Assert.Equal(((YamlSequenceNode)spec["grant_type_order"]).Children.Select(n => n.ToString()).Where(installed.Contains),
                metadata["grant_types_supported"]!.AsArray().Select(n => (string)n!));
            foreach (YamlMappingNode field in ((YamlSequenceNode)spec["fields"]).Children)
            {
                string name = field["name"].ToString();
                var required = ((YamlSequenceNode)field["when"]).Children.All(n => n.ToString() is "authorization_code_grant" or "challenge_methods" ? code : Enabled(n.ToString()));
                Assert.Equal(required, metadata.ContainsKey(name));
                if (required && field.Children.TryGetValue("value", out var expected))
                {
                    if (expected is YamlSequenceNode values) Assert.Equal(values.Children.Select(v => v.ToString()), metadata[name]!.AsArray().Select(n => (string)n!));
                    else Assert.Equal(expected.ToString(), metadata[name]!.ToJsonString());
                }
                metadata.Remove(name);
            }
            Assert.Empty(metadata);
        }
    }

    private static YamlNode Document(string spec)
    {
        var data = new YamlStream();
        using var reader = new StreamReader(new MemoryStream(Replay.Load("spec", spec)));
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
        var cases = JsonNode.Parse(Replay.Load("vectors", name))!["cases"]!.AsArray();
        Assert.NotEmpty(cases);
        return cases;
    }

    [Fact]
    public void GrantTypes()
    {
        foreach (var row in Cases("grant-type.json"))
        {
            string value = (string)row!["value"]!;
            Assert.Equal((bool)row["valid"]!, GrantType.TryParse(value, out _));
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
    public async Task TextRules()
    {
        var vectors = JsonElement.Parse(Replay.Load("vectors", "text.json"));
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
        var resolver = new IdentifierResolver<string>
        {
            EmailAsync = (value, _) => Task.FromResult<string?>("Email:" + value),
            PhoneAsync = (value, _) => Task.FromResult<string?>("Phone:" + value),
            UsernameAsync = (value, _) => Task.FromResult<string?>("Username:" + value)
        };
        var ct = TestContext.Current.CancellationToken;
        Assert.Null(await new IdentifierResolver<string>().ResolveAsync("unconfigured", ct));
        foreach (var row in Group("identifier-kind"))
        {
            var result = Identifiers.Classify(row.GetProperty("input").GetString()!);
            Assert.Equal(row.GetProperty("value").GetString(), result.Value);
            Assert.Equal(result.Kind + ":" + result.Value, await resolver.ResolveAsync(row.GetProperty("input").GetString()!, ct));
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
