namespace JwtInspector.Domain;

/// <summary>
/// Motivos por los que un token no puede analizarse. Son códigos estables:
/// el CLI los usa para decidir el mensaje y el exit code, sin comparar texto.
/// </summary>
public enum JwtErrorCode
{
    /// <summary>El token está vacío o solo tiene espacios.</summary>
    EmptyToken,

    /// <summary>No tiene la forma header.payload.signature.</summary>
    InvalidStructure,

    /// <summary>Un segmento no es Base64Url válido.</summary>
    InvalidBase64Url,

    /// <summary>El header o el payload no son un objeto JSON válido.</summary>
    InvalidJson
}

/// <summary>Error de parseo con código estable y mensaje para el usuario.</summary>
public sealed record JwtError(JwtErrorCode Code, string Message);
