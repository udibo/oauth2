using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Diagnostics;
using Microsoft.CodeAnalysis.Operations;

namespace Udibo.OAuth2.Build;

[DiagnosticAnalyzer(LanguageNames.CSharp)]
public sealed class SecretFlowAnalyzer : DiagnosticAnalyzer
{
    private static readonly DiagnosticDescriptor Rule = new(
        "UDIBO001", "Preserve typed credentials",
        "Conversion of Secret to '{0}' loses the credential. Use a typed member or explicitly expose at the wire boundary",
        "Security", DiagnosticSeverity.Error, isEnabledByDefault: true);

    public override ImmutableArray<DiagnosticDescriptor> SupportedDiagnostics => [Rule];

    public override void Initialize(AnalysisContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        context.ConfigureGeneratedCodeAnalysis(GeneratedCodeAnalysisFlags.None);
        context.EnableConcurrentExecution();
        context.RegisterCompilationStartAction(start =>
        {
            var secret = start.Compilation.GetTypeByMetadataName("Udibo.OAuth2.Secret");
            if (secret is null) return;
            start.RegisterOperationAction(action =>
            {
                var conversion = (IConversionOperation)action.Operation;
                if (conversion.Parent?.Parent is IInvocationOperation call &&
                    call.TargetMethod.Name == "ThrowIfNull" &&
                    call.TargetMethod.ContainingType.ToDisplayString() == "System.ArgumentNullException") return;
                if (SymbolEqualityComparer.Default.Equals(conversion.Operand.Type, secret) &&
                    conversion.Type is { } target &&
                    (target.SpecialType == SpecialType.System_Object || target.TypeKind is TypeKind.Interface or TypeKind.Dynamic))
                    action.ReportDiagnostic(Diagnostic.Create(Rule, conversion.Syntax.GetLocation(), target));
            }, OperationKind.Conversion);
        });
    }
}
