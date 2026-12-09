using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace JwtInspector.Cli.Tests;

/// <summary>
/// Genera tokens JWT reales (Base64Url + HMAC-SHA256) para las pruebas del
/// CLI. Se firma de verdad para que la verificación que hace el producto no
/// se esté probando contra un token inventado.
/// </summary>
internal static class TestTokens
{
    /// <summary>Secreto con el que se firma el token de referencia.</summary>
    public const string Secret = "secreto-de-prueba-para-jwt-inspector";

    /// <summary>Secreto distinto, para comprobar que la firma se rechaza.</summary>
    public const string WrongSecret = "otro-secreto-que-no-corresponde";

    /// <summary>
    /// Token HS256 completo (iss, sub, aud, iat, nbf, exp, jti, scope) válido
    /// en la ventana de tiempo indicada. Por defecto: emitido hace un minuto y
    /// con expiración dentro de una hora.
    /// </summary>
    public static string CreateHs256Token(
        string secret = Secret,
        DateTimeOffset? issuedAt = null)
    {
        var now = issuedAt ?? DateTimeOffset.UtcNow;

        var header = Serialize(new Dictionary<string, object?>
        {
            ["alg"] = "HS256",
            ["typ"] = "JWT",
            ["kid"] = "clave-de-prueba"
        });

        var payload = Serialize(new Dictionary<string, object?>
        {
            ["iss"] = "https://ejemplo.test",
            ["sub"] = "usuario-123",
            ["aud"] = new[] { "api-alpha", "api-beta" },
            ["iat"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
            ["jti"] = "id-de-prueba",
            ["scope"] = "read:todo"
        });

        return Sign(header, payload, secret);
    }

    /// <summary>
    /// Token sin firma (<c>"alg":"none"</c>). Es el caso clásico de token
    /// inseguro que el analizador debe marcar como Error.
    /// </summary>
    public static string CreateAlgNoneToken()
    {
        var header = Serialize(new Dictionary<string, object?>
        {
            ["alg"] = "none",
            ["typ"] = "JWT"
        });

        var payload = Serialize(new Dictionary<string, object?>
        {
            ["sub"] = "usuario-sin-firma",
            ["exp"] = DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeSeconds()
        });

        // Tres segmentos con firma vacía: la forma habitual de un token "none".
        return $"{header}.{payload}.";
    }

    private static string Serialize(Dictionary<string, object?> value) =>
        Base64Url(JsonSerializer.SerializeToUtf8Bytes(value));

    private static string Sign(string header, string payload, string secret)
    {
        var signingInput = $"{header}.{payload}";

        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(secret));
        var signature = hmac.ComputeHash(Encoding.ASCII.GetBytes(signingInput));

        return $"{signingInput}.{Base64Url(signature)}";
    }

    /// <summary>Codifica en Base64Url (RFC 4648 §5) sin padding.</summary>
    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}
