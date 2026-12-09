namespace JwtInspector.Domain;

/// <summary>
/// Gravedad de un hallazgo. El CLI la traduce a color y a exit code:
/// <see cref="Error"/> marca un token inseguro o inválido.
/// </summary>
public enum Severity
{
    Info,
    Warning,
    Error
}

/// <summary>
/// Hallazgo del análisis: un código estable, su gravedad y un mensaje
/// explicativo en español, pensado para mostrarse al usuario.
/// </summary>
public sealed record Finding(string Code, Severity Severity, string Message);

/// <summary>
/// Estado de la verificación de firma. <see cref="NotAttempted"/> se usa
/// cuando el usuario no pasó un secreto.
/// </summary>
public enum VerificationStatus
{
    NotAttempted,
    Valid,
    Invalid,
    UnsupportedAlgorithm,
    MissingSecret
}

/// <summary>Resultado de verificar la firma del token.</summary>
public sealed record SignatureVerification(
    VerificationStatus Status,
    string Algorithm,
    string? Message = null);

/// <summary>
/// Informe completo: token parseado, hallazgos del analizador y resultado
/// de la verificación de firma. Es el contrato que consume el CLI.
/// </summary>
public sealed record InspectionReport(
    JwtToken Token,
    IReadOnlyList<Finding> Findings,
    SignatureVerification Verification)
{
    public bool HasErrors => Findings.Any(finding => finding.Severity == Severity.Error);

    public bool HasWarnings => Findings.Any(finding => finding.Severity == Severity.Warning);
}
