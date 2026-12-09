using System.Text.Json;

namespace JwtInspector.Domain;

/// <summary>
/// Token JWT ya decodificado. Guarda los segmentos originales porque la
/// firma se calcula exactamente sobre "header.payload" tal cual vino.
/// </summary>
public sealed record JwtToken(
    JwtHeader Header,
    JwtPayload Payload,
    string Raw,
    string RawHeader,
    string RawPayload,
    string RawSignature)
{
    /// <summary>Indica si el token trae un segmento de firma no vacío.</summary>
    public bool HasSignature => RawSignature.Length > 0;

    /// <summary>Entrada exacta sobre la que se firma: <c>header.payload</c>.</summary>
    public string SigningInput => $"{RawHeader}.{RawPayload}";
}

/// <summary>
/// Parser puro de JWT (sin validar firma ni caducidad).
///
/// Acepta tokens de 2 o 3 segmentos: un token sin firma ("alg":"none")
/// puede terminar en punto o no. Cualquier otra cantidad es inválida.
/// </summary>
public static class JwtParser
{
    private static readonly JsonDocumentOptions JsonOptions = new()
    {
        AllowTrailingCommas = false,
        CommentHandling = JsonCommentHandling.Disallow
    };

    /// <summary>
    /// Intenta parsear el token. Devuelve false y un <see cref="JwtError"/>
    /// con código estable si la estructura, el Base64Url o el JSON fallan.
    /// </summary>
    public static bool TryParse(
        string? raw,
        out JwtToken? token,
        out JwtError? error)
    {
        token = null;
        error = null;

        var value = raw?.Trim();
        if (string.IsNullOrEmpty(value))
        {
            error = new JwtError(JwtErrorCode.EmptyToken, "El token está vacío.");
            return false;
        }

        var segments = value.Split('.');
        if (segments.Length is < 2 or > 3)
        {
            error = new JwtError(
                JwtErrorCode.InvalidStructure,
                "Un JWT debe tener el formato header.payload o header.payload.signature.");
            return false;
        }

        if (!TryDecodeSegment(segments[0], out var headerBytes) ||
            !TryDecodeSegment(segments[1], out var payloadBytes))
        {
            error = new JwtError(
                JwtErrorCode.InvalidBase64Url,
                "El header o el payload no son Base64Url válido.");
            return false;
        }

        if (!TryReadObject(headerBytes, out var headerElement) ||
            !TryReadObject(payloadBytes, out var payloadElement))
        {
            error = new JwtError(
                JwtErrorCode.InvalidJson,
                "El header o el payload no son un objeto JSON válido.");
            return false;
        }

        var signature = segments.Length == 3 ? segments[2] : string.Empty;

        if (signature.Length > 0 && !TryDecodeSegment(signature, out _))
        {
            error = new JwtError(
                JwtErrorCode.InvalidBase64Url,
                "La firma no es Base64Url válido.");
            return false;
        }

        token = new JwtToken(
            new JwtHeader(ToDictionary(headerElement), headerElement),
            new JwtPayload(ToDictionary(payloadElement), payloadElement),
            value,
            segments[0],
            segments[1],
            signature);

        return true;
    }

    /// <summary>
    /// Decodifica Base64Url (RFC 4648 §5) sin lanzar: valida longitud,
    /// padding y caracteres antes de convertir.
    /// </summary>
    public static bool TryDecodeSegment(string segment, out byte[] bytes)
    {
        bytes = [];

        if (segment.Length % 4 == 1)
        {
            return false;
        }

        var normalized = segment
            .Replace('-', '+')
            .Replace('_', '/')
            .PadRight(segment.Length + (4 - segment.Length % 4) % 4, '=');

        var buffer = new byte[normalized.Length];
        if (!Convert.TryFromBase64String(normalized, buffer, out var written))
        {
            return false;
        }

        bytes = buffer[..written];
        return true;
    }

    private static bool TryReadObject(byte[] utf8Json, out JsonElement element)
    {
        element = default;

        try
        {
            using var document = JsonDocument.Parse(utf8Json, JsonOptions);

            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return false;
            }

            // Clone() desacopla el elemento del documento para poder
            // descartarlo y aun así conservar el árbol.
            element = document.RootElement.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static IReadOnlyDictionary<string, JsonElement> ToDictionary(JsonElement root)
    {
        var claims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);

        foreach (var property in root.EnumerateObject())
        {
            claims[property.Name] = property.Value.Clone();
        }

        return claims;
    }
}
