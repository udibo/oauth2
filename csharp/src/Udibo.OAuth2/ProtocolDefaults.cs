namespace Udibo.OAuth2;

// Values in spec/defaults.yaml. Duration properties are in seconds.
internal static class ProtocolDefaults
{
    internal static int AuthorizationCodeLifetime => 600;
    internal static int AccessTokenLifetime => 3600;
    internal static int RefreshTokenLifetime => 1209600;
    internal static int DeviceCodeLifetime => 1800;
    internal static int DeviceCodeInterval => 5;
    internal static int Pbkdf2Iterations => 600000;
    internal static int Pbkdf2LegacyIterations => 100000;
    internal static int MaxRequestBodyBytes => 65536;
    internal static int MaxTokenBodyBytes => 16384;
    internal static int MaxResponseBytes => 65536;
    internal static int MaxKeySetBytes => 262144;
    internal static int MaxIdTokenBytes => 3900;
    internal static int MaxAccessTokenBytes => 7900;
    internal static int ResourceServerClockSkew => 0;
    internal static int JwksTokenReaderClockSkew => 30;
    internal static int RequestTimeout => 10;
    internal static int JwksFetchTimeout => 5;
    internal static int IdTokenClockTolerance => 120;
    internal static string Realm => "Service";
    internal static string DiscoveryCacheControl => "no-store";
    internal static string JwksCacheControl => "public, max-age=300";
}
