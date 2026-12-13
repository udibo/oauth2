using System.Net;
using System.Net.Http.Headers;

namespace Udibo.OAuth2;

internal enum FixedAnswer
{
    ClientAuthentication, InvalidGrant, Introspection, Revocation, AuthorizationClientLookup
}

// Only an outer local 4xx can select the endpoint's fixed refusal. Never relay
// application headers, descriptions, redirects or extension fields here.
internal static class EndpointFailure
{
    internal static HttpResponseMessage Respond(FixedAnswer answer, Exception exception, HttpRequestMessage request,
        string? realm = null, CancellationToken cancellationToken = default)
    {
        var error = OAuth2Exception.FromException(exception, cancellationToken);
        realm ??= ProtocolDefaults.Realm;
        if (realm.Any(c => c is < ' ' or > '~')) throw new ArgumentException("Realm must be printable ASCII.", nameof(realm));
        var response = error.Status >= 500
            ? new OAuth2Exception(ErrorCode.ServerError, new() { Cause = exception }).ToOAuth2Response()
            : answer switch
            {
                FixedAnswer.ClientAuthentication => new OAuth2Exception(ErrorCode.InvalidClient).ToOAuth2Response(),
                FixedAnswer.InvalidGrant => new OAuth2Exception(ErrorCode.InvalidGrant).ToOAuth2Response(),
                FixedAnswer.Introspection => Inactive(),
                FixedAnswer.Revocation => new HttpResponseMessage(HttpStatusCode.OK),
                FixedAnswer.AuthorizationClientLookup => new OAuth2Exception(ErrorCode.InvalidClient, new() { Message = "client not found" }).ToOAuth2Response(),
                _ => throw new ArgumentOutOfRangeException(nameof(answer))
            };
        if (answer == FixedAnswer.AuthorizationClientLookup ||
            answer == FixedAnswer.Revocation && response.IsSuccessStatusCode) return response;
        response.Headers.CacheControl = new CacheControlHeaderValue { NoStore = true };
        response.Headers.Pragma.Add(new NameValueHeaderValue("no-cache"));
        if (response.StatusCode == HttpStatusCode.Unauthorized && request.Headers.Contains("Authorization"))
        {
            var escaped = realm.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
            response.Headers.WwwAuthenticate.Add(new AuthenticationHeaderValue("Basic", $"realm=\"{escaped}\""));
        }
        return response;
    }

    private static HttpResponseMessage Inactive()
    {
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent("""{"active":false}"""u8.ToArray()) };
        response.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json;charset=UTF-8");
        return response;
    }
}
