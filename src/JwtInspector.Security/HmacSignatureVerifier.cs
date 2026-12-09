using System.Security.Cryptography;
using System.Text;
using JwtInspector.Domain;

namespace JwtInspector.Security;

/// <summary>
/// Verificador de firmas HMAC (HS256 / HS384 / HS512) para JWT.
///
/// Reglas de seguridad que aplica esta clase y el porqué de cada una:
///
/// 1. Solo HMAC simétrico. Un token firmado con un algoritmo asimétrico
///    (RS*, PS*, ES*, EdDSA) NUNCA se valida aquí. Si se aceptara el
///    "secreto" (que en la práctica suele ser la clave pública del emisor)
///    como si fuera una clave HMAC, cualquiera que conozca esa clave
///    pública podría firmar tokens que este verificador daría por válidos.
///    Ese es el ataque de confusión de algoritmos: por eso los algoritmos
///    no soportados se reportan como <see cref="VerificationStatus.UnsupportedAlgorithm"/>
///    con un mensaje explícito, en lugar de intentar "algo parecido".
///
/// 2. Comparación en tiempo constante. La firma esperada y la recibida se
///    comparan con <see cref="CryptographicOperations.FixedTimeEquals(ReadOnlySpan{byte}, ReadOnlySpan{byte})"/>
///    sobre los bytes ya decodificados. Comparar los textos Base64 con
///    <c>==</c> (o con <see cref="string.Equals(string?, string?)"/>) filtra
///    información por el tiempo de respuesta: un atacante puede ir
///    adivinando la firma byte a byte midiendo cuánto tarda en fallar.
///
/// 3. Un secreto ausente no es un secreto vacío. <c>null</c> significa
///    "no verificar" (<see cref="VerificationStatus.NotAttempted"/>); una
///    cadena vacía o solo con espacios significa "el usuario pidió verificar
///    pero no dio secreto" (<see cref="VerificationStatus.MissingSecret"/>).
///    Un HMAC con clave vacía es perfectamente calculable, así que si no se
///    distinguiera, un token forjado con clave vacía pasaría como válido.
///
/// Esta clase no lanza excepciones ante tokens malformados: cualquier firma
/// que no se pueda decodificar o que no tenga el largo del MAC se reporta
/// como <see cref="VerificationStatus.Invalid"/>.
/// </summary>
public sealed class HmacSignatureVerifier : ISignatureVerifier
{
    /// <summary>Valor de <c>alg</c> que indica un token sin firmar (RFC 7519 §6.1).</summary>
    private const string NoneAlgorithm = "none";

    private const string HmacAlgorithm256 = "HS256";
    private const string HmacAlgorithm384 = "HS384";
    private const string HmacAlgorithm512 = "HS512";

    /// <summary>
    /// Verifica la firma del token usando <paramref name="secret"/> como
    /// clave HMAC compartida (codificada en UTF-8, tal cual se recibió).
    /// </summary>
    /// <param name="token">Token ya parseado; el HMAC se calcula sobre <see cref="JwtToken.SigningInput"/>.</param>
    /// <param name="secret">
    /// Secreto compartido en texto. <c>null</c> indica "no verificar".
    /// No se recorta ni se decodifica (ni Base64 ni hexadecimal): un secreto
    /// puede contener espacios significativos y adivinarlos rompería la
    /// interoperabilidad con quien generó el token.
    /// </param>
    /// <returns>El resultado de la verificación, con un mensaje en español cuando hay error.</returns>
    public SignatureVerification Verify(JwtToken token, string? secret)
    {
        ArgumentNullException.ThrowIfNull(token);

        var algorithm = token.Header.Algorithm;
        var reportedAlgorithm = string.IsNullOrWhiteSpace(algorithm)
            ? "(sin alg)"
            : algorithm;

        // Sin secreto no se intenta nada: es mejor decir "no verifiqué" que
        // arriesgar un falso "inválido" o un falso "válido".
        if (secret is null)
        {
            return new SignatureVerification(
                VerificationStatus.NotAttempted,
                reportedAlgorithm,
                "No se proporcionó secreto: la firma no se verificó.");
        }

        // Un secreto vacío o de solo espacios no verifica nada de verdad y,
        // peor todavía, permitiría validar tokens forjados con clave vacía.
        if (string.IsNullOrWhiteSpace(secret))
        {
            return new SignatureVerification(
                VerificationStatus.MissingSecret,
                reportedAlgorithm,
                "El secreto está vacío o solo contiene espacios: no hay nada con qué verificar la firma.");
        }

        // Un token sin firma (alg ausente o "none") no tiene nada que verificar.
        // Se reporta como no soportado y se avisa: aceptarlo sería aceptar
        // cualquier token sin ninguna credencial.
        if (string.IsNullOrWhiteSpace(algorithm) ||
            string.Equals(algorithm, NoneAlgorithm, StringComparison.OrdinalIgnoreCase))
        {
            return new SignatureVerification(
                VerificationStatus.UnsupportedAlgorithm,
                reportedAlgorithm,
                "El token no está firmado: el header no trae 'alg' o trae 'none'. " +
                "Nunca aceptes un token sin firma como válido.");
        }

        if (!TryResolveHmac(algorithm, out var hashAlgorithm))
        {
            return new SignatureVerification(
                VerificationStatus.UnsupportedAlgorithm,
                algorithm,
                DescribeUnsupportedAlgorithm(algorithm));
        }

        // La firma de un token HMAC válido siempre está presente y en Base64Url.
        // Si no se puede decodificar, el token está roto: Invalid, sin excepción.
        if (!JwtParser.TryDecodeSegment(token.RawSignature, out var receivedSignature))
        {
            return new SignatureVerification(
                VerificationStatus.Invalid,
                algorithm,
                "El segmento de firma no es Base64Url válido: no se puede comprobar la firma.");
        }

        var key = Encoding.UTF8.GetBytes(secret);
        var signingInput = Encoding.UTF8.GetBytes(token.SigningInput);
        var expectedSignature = ComputeHmac(hashAlgorithm, key, signingInput);

        // El largo esperado lo fija el algoritmo (32, 48 o 64 bytes). Es
        // información pública, así que compararlo antes no filtra secretos y
        // permite dar un mensaje más útil que un simple "no coincide".
        // FixedTimeEquals también devolvería false con largos distintos, pero
        // nunca lanza: no hace falta try/catch.
        if (receivedSignature.Length != expectedSignature.Length)
        {
            return new SignatureVerification(
                VerificationStatus.Invalid,
                algorithm,
                $"La firma tiene un largo inválido para {algorithm}: " +
                $"se esperaban {expectedSignature.Length} bytes y llegaron {receivedSignature.Length}.");
        }

        if (!CryptographicOperations.FixedTimeEquals(expectedSignature, receivedSignature))
        {
            return new SignatureVerification(
                VerificationStatus.Invalid,
                algorithm,
                $"La firma no coincide con el cálculo {algorithm}: el token fue modificado " +
                "o el secreto no es el correcto.");
        }

        return new SignatureVerification(
            VerificationStatus.Valid,
            algorithm,
            $"Firma {algorithm} verificada correctamente.");
    }

    /// <summary>
    /// Traduce el <c>alg</c> del token al hash HMAC correspondiente.
    /// La comparación es exacta (ordinal) porque los nombres de algoritmo de
    /// JOSE distinguen mayúsculas: aceptar variantes sería inventar reglas
    /// que el emisor no declaró.
    /// </summary>
    private static bool TryResolveHmac(string algorithm, out HashAlgorithmName hashAlgorithm)
    {
        switch (algorithm)
        {
            case HmacAlgorithm256:
                hashAlgorithm = HashAlgorithmName.SHA256;
                return true;
            case HmacAlgorithm384:
                hashAlgorithm = HashAlgorithmName.SHA384;
                return true;
            case HmacAlgorithm512:
                hashAlgorithm = HashAlgorithmName.SHA512;
                return true;
            default:
                hashAlgorithm = default;
                return false;
        }
    }

    /// <summary>
    /// Mensaje para algoritmos no soportados. El texto es la parte que el
    /// usuario ve en el CLI, así que explica el riesgo concreto en vez de
    /// decir solo "no soportado".
    /// </summary>
    private static string DescribeUnsupportedAlgorithm(string algorithm) =>
        IsAsymmetric(algorithm)
            ? $"El algoritmo '{algorithm}' es asimétrico: se verifica con la clave pública del emisor " +
              "y no con un secreto compartido. Este verificador solo calcula HMAC (HS256, HS384, HS512). " +
              "Nunca valides un token asimétrico usando la clave pública como si fuera un secreto HMAC: " +
              "ese es el ataque de confusión de algoritmos, y permitiría a cualquiera que conozca la " +
              "clave pública falsificar tokens que se darían por válidos."
            : $"El algoritmo '{algorithm}' no está soportado por este verificador, que solo hace HMAC " +
              "(HS256, HS384, HS512). Ningún algoritmo asimétrico o desconocido debe validarse con un " +
              "secreto compartido: usar la clave pública como secreto HMAC es el ataque de confusión " +
              "de algoritmos y permitiría falsificar tokens.";

    /// <summary>
    /// Detecta familias asimétricas por prefijo (RSASSA-PKCS1: RS*, RSASSA-PSS: PS*,
    /// ECDSA: ES*, EdDSA: Ed*). Es solo para elegir el mensaje: la decisión de
    /// seguridad (no verificar) ya se tomó al no estar en la lista HMAC.
    /// </summary>
    private static bool IsAsymmetric(string algorithm) =>
        algorithm.StartsWith("RS", StringComparison.Ordinal) ||
        algorithm.StartsWith("PS", StringComparison.Ordinal) ||
        algorithm.StartsWith("ES", StringComparison.Ordinal) ||
        algorithm.StartsWith("Ed", StringComparison.Ordinal);

    /// <summary>
    /// Calcula el HMAC con las primitivas estáticas de .NET, que no requieren
    /// instanciar ni disponer nada. La clave se usa tal cual (bytes UTF-8):
    /// HMAC ya normaliza claves más largas que su bloque.
    /// </summary>
    private static byte[] ComputeHmac(HashAlgorithmName hashAlgorithm, byte[] key, byte[] signingInput) =>
        hashAlgorithm.Name switch
        {
            "SHA256" => HMACSHA256.HashData(key, signingInput),
            "SHA384" => HMACSHA384.HashData(key, signingInput),
            "SHA512" => HMACSHA512.HashData(key, signingInput),
            // Inalcanzable: TryResolveHmac solo devuelve estos tres nombres.
            _ => throw new ArgumentOutOfRangeException(
                nameof(hashAlgorithm),
                hashAlgorithm.Name,
                "Algoritmo HMAC no previsto.")
        };
}
