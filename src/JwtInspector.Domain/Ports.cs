namespace JwtInspector.Domain;

/// <summary>
/// Puerto del analizador de claims. Recibe el token ya parseado y la hora
/// actual explícita para que los tests sean deterministas.
/// </summary>
public interface ITokenAnalyzer
{
    IReadOnlyList<Finding> Analyze(JwtToken token, DateTimeOffset now);
}

/// <summary>
/// Puerto del verificador de firma. Un secreto null significa "no verificar":
/// el resultado debe ser <see cref="VerificationStatus.NotAttempted"/>.
/// </summary>
public interface ISignatureVerifier
{
    SignatureVerification Verify(JwtToken token, string? secret);
}
