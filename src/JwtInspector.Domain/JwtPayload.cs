using System.Text.Json;

namespace JwtInspector.Domain;

/// <summary>
/// Payload (claims set) decodificado. Los claims se guardan crudos y los
/// registrados de RFC 7519 se exponen tipados.
/// </summary>
public sealed record JwtPayload(
    IReadOnlyDictionary<string, JsonElement> Claims,
    JsonElement Raw)
{
    public string? Issuer => GetString("iss");

    public string? Subject => GetString("sub");

    public string? JwtId => GetString("jti");

    /// <summary>
    /// <c>aud</c> puede ser un string o un array de strings según el RFC.
    /// Se normaliza siempre a lista.
    /// </summary>
    public IReadOnlyList<string> Audiences
    {
        get
        {
            if (!Claims.TryGetValue("aud", out var value))
            {
                return [];
            }

            return value.ValueKind switch
            {
                JsonValueKind.String => [value.GetString()!],
                JsonValueKind.Array => value.EnumerateArray()
                    .Where(item => item.ValueKind == JsonValueKind.String)
                    .Select(item => item.GetString()!)
                    .ToList(),
                _ => []
            };
        }
    }

    public DateTimeOffset? IssuedAt => GetNumericDate("iat");

    public DateTimeOffset? NotBefore => GetNumericDate("nbf");

    public DateTimeOffset? ExpiresAt => GetNumericDate("exp");

    public string? GetString(string name)
    {
        if (!Claims.TryGetValue(name, out var value))
        {
            return null;
        }

        return value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.Number => value.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => null
        };
    }

    /// <summary>
    /// Lee un NumericDate (segundos desde epoch). Devuelve null si el claim
    /// no existe o no es numérico, en vez de asumir 1970.
    /// </summary>
    public DateTimeOffset? GetNumericDate(string name)
    {
        if (!Claims.TryGetValue(name, out var value) || value.ValueKind != JsonValueKind.Number)
        {
            return null;
        }

        if (!value.TryGetInt64(out var seconds))
        {
            return null;
        }

        return DateTimeOffset.FromUnixTimeSeconds(seconds);
    }
}
