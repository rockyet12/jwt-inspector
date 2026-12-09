using System.Text.Json;

namespace JwtInspector.Domain;

/// <summary>
/// Header decodificado del JWT. Se conservan los claims crudos para no
/// perder campos no estándar, y se exponen los habituales ya tipados.
/// </summary>
public sealed record JwtHeader(
    IReadOnlyDictionary<string, JsonElement> Claims,
    JsonElement Raw)
{
    /// <summary>Algoritmo declarado (<c>alg</c>), o null si falta.</summary>
    public string? Algorithm => GetString("alg");

    /// <summary>Tipo de token (<c>typ</c>), normalmente "JWT".</summary>
    public string? Type => GetString("typ");

    /// <summary>Identificador de clave (<c>kid</c>) cuando está presente.</summary>
    public string? KeyId => GetString("kid");

    /// <summary>
    /// Devuelve un claim como string, aceptando números y booleanos por
    /// conveniencia: los JWT reales no siempre respetan el tipo esperado.
    /// </summary>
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
}
