using System.Text;
using SharpFuzz;
using Udibo.OAuth2;

if (args is ["--instrument", var path])
{
    if (!Fuzzer.Instrument(path, _ => true, Options.Value).Any()) throw new InvalidOperationException("No instrumented types.");
    return;
}

string target = Environment.GetEnvironmentVariable("UDIBO_FUZZ_TARGET") ?? throw new InvalidOperationException();
Fuzzer.LibFuzzer.Run(bytes =>
{
    string input = Encoding.UTF8.GetString(bytes);
    switch (target)
    {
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
