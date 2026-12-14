using System;
using System.Threading.Tasks;
using Udibo.OAuth2.Testing.Contracts;
using Xunit;

namespace Udibo.OAuth2.Testing.Xunit;

/// <summary>Source adapter for xUnit v3. Link this file into your test project.</summary>
internal static class ContractAdapter
{
    internal static TheoryDataRow<ContractCase> Row(ContractCase test, string suffix = "") =>
        new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id + suffix);

    internal static Task RunAsync(ContractCase test)
    {
        ArgumentNullException.ThrowIfNull(test);
        if (test.SkipReason is { } reason) Assert.Skip(reason);
        return test.RunAsync(TestContext.Current.CancellationToken);
    }
}
