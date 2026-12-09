using System.Text;
using System.Text.Json;
using JwtInspector.Domain;

namespace JwtInspector.Analysis.Tests;

/// <summary>
/// Fábrica de tokens de prueba reales: arma el string <c>header.payload[.signature]</c>
/// en Base64Url y lo pasa por <see cref="JwtParser.TryParse"/>. Así los tests
/// ejercitan el mismo camino que el CLI en producción en vez de construir
/// objetos de dominio a mano (que nunca detectaría fallos de parseo).
/// </summary>
internal static class TokenFactory
{
    /// <summary>Token por defecto de tres segmentos con firma HMAC ficticia.</summary>
    private const string DefaultAlgorithm = "HS256";
    private const string DefaultSignature = "firma-falsa-hs256";

    /// <summary>
    /// Crea un token con el header y el payload JSON indicados. El tercer
    /// segmento (firma) se agrega solo si <paramref name="withSignature"/> es
    /// true; si no, el token queda como <c>header.payload</c> sin firma.
    /// </summary>
    public static JwtToken Create(
        string headerJson,
        string payloadJson,
        bool withSignature = true)
    {
        var header = Encode(headerJson);
        var payload = Encode(payloadJson);
        var raw = withSignature
            ? $"{header}.{payload}.{Encode(DefaultSignature)}"
            : $"{header}.{payload}";

        Assert.True(
            JwtParser.TryParse(raw, out var token, out var error),
            $"El token de prueba no pudo parsearse: {error?.Code} - {error?.Message}");

        return token!;
    }

    /// <summary>
    /// Construye un token "normal" (HS256, typ JWT, firmado) a partir de los
    /// claims del payload, para los casos que solo quieren variar el payload.
    /// </summary>
    public static JwtToken FromPayload(
        string payloadJson,
        string? headerJson = null,
        bool withSignature = true) =>
        Create(headerJson ?? DefaultHeader(), payloadJson, withSignature);

    /// <summary>Header estándar: HS256 y typ JWT.</summary>
    public static string DefaultHeader() =>
        Json(new { alg = DefaultAlgorithm, typ = "JWT" });

    /// <summary>
    /// Serializa un objeto anónimo a JSON usando <see cref="JsonSerializer"/>
    /// con las opciones por defecto: nada de indentación ni de nulos escritos,
    /// variables que no queremos en el token de prueba.
    /// </summary>
    public static string Json(object value) => JsonSerializer.Serialize(value);

    /// <summary>
    /// Codifica texto UTF-8 en Base64Url (RFC 4648 §5): sin padding y con
    /// <c>-</c>/<c>_</c> en lugar de <c>+</c>/<c>/</c>, igual que un JWT real.
    /// </summary>
    private static string Encode(string text) => Base64UrlEncode(Encoding.UTF8.GetBytes(text));

    /// <summary>
    /// Conversión Base64 estándar a Base64Url: se quita el relleno '=' y se
    /// sustituyen los dos caracteres no seguros en URLs.
    /// </summary>
    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
