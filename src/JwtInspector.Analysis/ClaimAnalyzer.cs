using System.Globalization;
using JwtInspector.Domain;

namespace JwtInspector.Analysis;

/// <summary>
/// Analizador de claims: recibe un token ya parseado y produce hallazgos
/// (código estable + gravedad + mensaje en español) sobre su header y su
/// payload. No toca la firma: verificar el HMAC/RSA es responsabilidad de
/// <c>JwtInspector.Security</c>. Aquí solo se advierte cuando el token
/// declara <c>alg: none</c> o directamente no trae segmento de firma.
///
/// Decisiones de diseño:
/// <list type="bullet">
///   <item>
///     La hora se recibe como parámetro (<c>now</c>) en vez de leer el reloj:
///     así los tests son deterministas y el CLI puede simular fechas.
///   </item>
///   <item>
///     Los códigos son snake_case en inglés y forman parte del contrato público
///     (el CLI y los tests comparan contra ellos), por eso se centralizan en
///     <see cref="Codes"/> y nunca se derivan del texto del mensaje.
///   </item>
///   <item>
///     Los mensajes van en español, con la fecha o el número concreto que
///     motivó la advertencia, para que el usuario pueda actuar sin abrir el token.
///   </item>
///   <item>
///     El resultado se ordena de forma determinista: primero los errores,
///     luego las advertencias y al final la información; dentro de cada
///     gravedad se conserva el orden de evaluación de las reglas.
///   </item>
/// </list>
/// </summary>
public sealed class ClaimAnalyzer : ITokenAnalyzer
{
    /// <summary>
    /// Vida máxima razonable de un access token. Por encima de este umbral se
    /// advierte <see cref="Codes.LongLifetime"/>: cuanto más larga la vida,
    /// mayor la ventana de abuso si el token se filtra.
    /// </summary>
    private static readonly TimeSpan MaxRecommendedLifetime = TimeSpan.FromHours(24);

    /// <summary>
    /// Claims de tipo NumericDate (RFC 7519 §2) que validamos. Se recorren en
    /// este orden fijo para que los hallazgos salgan siempre igual.
    /// </summary>
    private static readonly string[] NumericDateClaims = ["exp", "iat", "nbf"];

    /// <summary>
    /// Analiza header y payload del token y devuelve los hallazgos ordenados
    /// (errores primero, luego advertencias, luego información). Si el token
    /// no presenta ningún problema, devuelve un único hallazgo informativo.
    /// </summary>
    /// <param name="token">Token ya parseado por <c>JwtParser</c>.</param>
    /// <param name="now">Instante de referencia para evaluar exp/iat/nbf.</param>
    /// <exception cref="ArgumentNullException">Si <paramref name="token"/> es null.</exception>
    public IReadOnlyList<Finding> Analyze(JwtToken token, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(token);

        var findings = new List<Finding>();

        AnalyzeAlgorithmAndSignature(token, findings);
        AnalyzeHeaderHints(token.Header, findings);
        AnalyzeNumericDates(token.Payload, now, findings);
        AnalyzeClaimsPresence(token.Payload, findings);

        if (findings.Count == 0)
        {
            findings.Add(new Finding(
                Codes.NoIssuesDetected,
                Severity.Info,
                "Los claims no presentan problemas: el token declara algoritmo, está firmado, " +
                "tiene fechas coherentes y los claims registrados esperados."));
        }

        return Order(findings);
    }

    /// <summary>
    /// Agrupa los hallazgos por gravedad (Error, Warning, Info) manteniendo
    /// el orden de evaluación dentro de cada grupo. <c>OrderByDescending</c> es
    /// estable en LINQ, así que el resultado es reproducible entre ejecuciones.
    /// </summary>
    private static IReadOnlyList<Finding> Order(List<Finding> findings) =>
        findings.OrderByDescending(finding => finding.Severity).ToList();

    /// <summary>
    /// Reglas sobre el algoritmo declarado y la presencia de firma.
    /// Un token sin firma no es verificable: cualquiera puede alterar sus
    /// claims, así que ambos casos son errores (no advertencias).
    /// </summary>
    private static void AnalyzeAlgorithmAndSignature(JwtToken token, List<Finding> findings)
    {
        var algorithm = token.Header.Algorithm;

        if (string.IsNullOrWhiteSpace(algorithm))
        {
            findings.Add(new Finding(
                Codes.AlgMissing,
                Severity.Error,
                "El header no declara el algoritmo ('alg'): el token no puede verificarse."));
        }
        else if (string.Equals(algorithm.Trim(), "none", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new Finding(
                Codes.AlgNone,
                Severity.Error,
                "El token declara 'alg: none': no está firmado y cualquiera puede modificarlo."));
        }

        if (!token.HasSignature)
        {
            findings.Add(new Finding(
                Codes.UnsignedToken,
                Severity.Error,
                "El token no incluye segmento de firma (header.payload): no hay nada que verificar."));
        }
    }

    /// <summary>
    /// Reglas sobre campos del header que afectan a cómo se validaría la
    /// firma: <c>typ</c> inesperado, extensiones críticas que no procesamos
    /// y URLs externas de claves (vector típico de SSRF).
    /// </summary>
    private static void AnalyzeHeaderHints(JwtHeader header, List<Finding> findings)
    {
        var type = header.Type;

        if (!string.IsNullOrWhiteSpace(type) &&
            !string.Equals(type.Trim(), "JWT", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new Finding(
                Codes.UnexpectedTyp,
                Severity.Warning,
                $"El header declara typ '{type}' en lugar de 'JWT': verificá que el emisor " +
                "use el formato esperado."));
        }

        if (header.Claims.ContainsKey("crit"))
        {
            findings.Add(new Finding(
                Codes.UnsupportedCrit,
                Severity.Warning,
                "El header usa 'crit' (extensiones críticas) y este inspector no las procesa: " +
                "un validador conforme debería rechazar el token."));
        }

        var keyUrls = new List<string>();
        if (header.Claims.ContainsKey("jku"))
        {
            keyUrls.Add("jku");
        }

        if (header.Claims.ContainsKey("x5u"))
        {
            keyUrls.Add("x5u");
        }

        if (keyUrls.Count > 0)
        {
            findings.Add(new Finding(
                Codes.ExternalKeyUrl,
                Severity.Warning,
                $"El header apunta a una URL externa de claves ({string.Join(", ", keyUrls)}): " +
                "riesgo de SSRF y de sustitución de claves; no la sigas a ciegas."));
        }
    }

    /// <summary>
    /// Valida los NumericDate (<c>exp</c>, <c>iat</c>, <c>nbf</c>) y su
    /// coherencia temporal: caducidad, ventana de validez, emisión futura,
    /// cronología imposible y vida total del token.
    /// </summary>
    private static void AnalyzeNumericDates(JwtPayload payload, DateTimeOffset now, List<Finding> findings)
    {
        // Claim presente pero no numérico: GetNumericDate devuelve null tanto
        // si falta como si el tipo es incorrecto, así que distinguimos con
        // ContainsKey para no confundir "ausente" con "mal formado".
        foreach (var name in NumericDateClaims)
        {
            if (payload.Claims.ContainsKey(name) && payload.GetNumericDate(name) is null)
            {
                findings.Add(new Finding(
                    $"invalid_numeric_date_{name}",
                    Severity.Warning,
                    $"El claim '{name}' no es un NumericDate válido (segundos desde epoch): " +
                    "los validadores pueden ignorarlo o rechazar el token."));
            }
        }

        var expiresAt = payload.GetNumericDate("exp");
        var issuedAt = payload.GetNumericDate("iat");
        var notBefore = payload.GetNumericDate("nbf");

        if (!payload.Claims.ContainsKey("exp"))
        {
            findings.Add(new Finding(
                Codes.MissingExp,
                Severity.Warning,
                "El token no tiene 'exp' (caducidad): una vez emitido no expira nunca."));
        }
        else if (expiresAt is { } exp && exp < now)
        {
            findings.Add(new Finding(
                Codes.TokenExpired,
                Severity.Warning,
                $"El token expiró el {Format(exp)} (hace {FormatSpan(now - exp)})."));
        }

        if (notBefore is { } nbf && nbf > now)
        {
            findings.Add(new Finding(
                Codes.NotYetValid,
                Severity.Warning,
                $"El token todavía no es válido: 'nbf' es {Format(nbf)}, " +
                $"faltan {FormatSpan(nbf - now)}."));
        }

        if (issuedAt is { } iat && iat > now)
        {
            findings.Add(new Finding(
                Codes.IssuedInFuture,
                Severity.Warning,
                $"El token fue emitido en el futuro según 'iat' ({Format(iat)}): " +
                "revisá el reloj del emisor o desconfiá del token."));
        }

        // Cronología imposible: el token nace después de morir (o de poder usarse).
        if (expiresAt is { } expForOrder && issuedAt is { } iatForOrder && expForOrder < iatForOrder)
        {
            findings.Add(new Finding(
                Codes.ExpBeforeIat,
                Severity.Warning,
                $"Incoherencia temporal: 'exp' ({Format(expForOrder)}) es anterior a " +
                $"'iat' ({Format(iatForOrder)})."));
        }

        if (expiresAt is { } expForWindow && notBefore is { } nbfForWindow && nbfForWindow > expForWindow)
        {
            findings.Add(new Finding(
                Codes.NbfAfterExp,
                Severity.Warning,
                $"Incoherencia temporal: 'nbf' ({Format(nbfForWindow)}) es posterior a " +
                $"'exp' ({Format(expForWindow)}), el token nunca sería válido."));
        }

        // Vida total: solo tiene sentido si ambos extremos son fechas válidas.
        if (expiresAt is { } expLifetime && issuedAt is { } iatLifetime)
        {
            var lifetime = expLifetime - iatLifetime;
            if (lifetime > MaxRecommendedLifetime)
            {
                findings.Add(new Finding(
                    Codes.LongLifetime,
                    Severity.Warning,
                    $"La vida del token ('exp' - 'iat') es de {FormatHours(lifetime)}, " +
                    $"más de {(int)MaxRecommendedLifetime.TotalHours} h: reducí su duración o usá refresh tokens."));
            }
        }
    }

    /// <summary>
    /// Comprueba la presencia de los claims registrados que suelen necesitar
    /// los validadores aguas abajo: audiencia, emisor y (si existe) que la
    /// audiencia tenga algún valor usable.
    /// </summary>
    private static void AnalyzeClaimsPresence(JwtPayload payload, List<Finding> findings)
    {
        if (!payload.Claims.ContainsKey("aud"))
        {
            findings.Add(new Finding(
                Codes.MissingAud,
                Severity.Warning,
                "El token no declara 'aud' (audiencia): el receptor no puede confirmar " +
                "que el token sea para él, lo que facilita el reuso entre servicios."));
        }
        else if (payload.Audiences.Count == 0)
        {
            findings.Add(new Finding(
                Codes.EmptyAudience,
                Severity.Warning,
                "El claim 'aud' está presente pero vacío o no es un string/array de strings: " +
                "se ignora como audiencia."));
        }

        if (!payload.Claims.ContainsKey("iss"))
        {
            findings.Add(new Finding(
                Codes.MissingIss,
                Severity.Warning,
                "El token no declara 'iss' (emisor): no se puede comprobar que lo emitió " +
                "una autoridad de confianza."));
        }
    }

    /// <summary>
    /// Formatea una fecha en UTC legible. Cultura invariante para que los
    /// mensajes no cambien según la configuración regional de la máquina.
    /// </summary>
    private static string Format(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);

    /// <summary>
    /// Describe una duración de forma humana (días y horas) para los mensajes.
    /// </summary>
    private static string FormatSpan(TimeSpan span)
    {
        var absolute = span.Duration();

        if (absolute.TotalDays >= 1)
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"{absolute.Days} d {absolute.Hours} h {absolute.Minutes} min");
        }

        if (absolute.TotalHours >= 1)
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"{absolute.Hours} h {absolute.Minutes} min");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{absolute.Minutes} min");
    }

    /// <summary>Horas con un decimal, para el mensaje de vida del token.</summary>
    private static string FormatHours(TimeSpan span) => string.Create(
        CultureInfo.InvariantCulture,
        $"{span.TotalHours:F1} h");

    /// <summary>
    /// Códigos estables de los hallazgos. Son snake_case en inglés y forman
    /// parte del contrato con el CLI: renombrarlos es un cambio de API.
    /// </summary>
    private static class Codes
    {
        public const string AlgMissing = "alg_missing";
        public const string AlgNone = "alg_none";
        public const string UnsignedToken = "unsigned_token";
        public const string UnexpectedTyp = "unexpected_typ";
        public const string UnsupportedCrit = "unsupported_crit";
        public const string ExternalKeyUrl = "external_key_url";
        public const string MissingExp = "missing_exp";
        public const string TokenExpired = "token_expired";
        public const string NotYetValid = "not_yet_valid";
        public const string IssuedInFuture = "issued_in_future";
        public const string ExpBeforeIat = "exp_before_iat";
        public const string NbfAfterExp = "nbf_after_exp";
        public const string LongLifetime = "long_lifetime";
        public const string MissingAud = "missing_aud";
        public const string EmptyAudience = "empty_aud";
        public const string MissingIss = "missing_iss";
        public const string NoIssuesDetected = "no_issues_detected";
    }
}
