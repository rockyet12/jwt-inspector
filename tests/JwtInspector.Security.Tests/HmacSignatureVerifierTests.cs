using System.Security.Cryptography;
using System.Text;
using JwtInspector.Domain;
using JwtInspector.Security;

namespace JwtInspector.Security.Tests;

/// <summary>
/// Tests de <see cref="HmacSignatureVerifier"/>.
///
/// Los tokens se arman a mano (header/payload en JSON → Base64Url → HMAC) para
/// no depender del parser ni de un generador de JWT: si el test usara el mismo
/// código que la implementación, un error compartido pasaría inadvertido. Aquí
/// solo se usa <see cref="JwtParser.TryParse"/> para convertir el token en el
/// objeto que consume el verificador, nunca para firmarlo.
/// </summary>
public sealed class HmacSignatureVerifierTests
{
    private const string Secret = "un-secreto-de-prueba-suficientemente-largo";
    private const string HeaderHs256 = """{"alg":"HS256","typ":"JWT"}""";
    private const string Payload = """{"sub":"1234567890","name":"Roque","iat":1516239022}""";

    private readonly HmacSignatureVerifier _verifier = new();

    [Fact]
    public void Verify_Hs256ConSecretoCorrecto_DevuelveValid()
    {
        var token = ParseToken(CreateToken(HeaderHs256, Payload, Secret, HashAlgorithmName.SHA256));

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Valid, result.Status);
        Assert.Equal("HS256", result.Algorithm);
        Assert.NotNull(result.Message);
    }

    [Fact]
    public void Verify_Hs256ConSecretoIncorrecto_DevuelveInvalid()
    {
        var token = ParseToken(CreateToken(HeaderHs256, Payload, Secret, HashAlgorithmName.SHA256));

        // Mismo largo que el secreto correcto: el fallo debe venir de la
        // comparación HMAC, no de una diferencia de longitud trivial.
        var result = _verifier.Verify(token, "otro-secreto-de-prueba-igual-de-largo");

        Assert.Equal(VerificationStatus.Invalid, result.Status);
        Assert.Equal("HS256", result.Algorithm);
    }

    [Fact]
    public void Verify_Hs256ConPayloadManipulado_DevuelveInvalid()
    {
        var token = ParseToken(CreateToken(HeaderHs256, Payload, Secret, HashAlgorithmName.SHA256));

        // Se cambia el payload sin recalcular la firma: el ESCENARIO clásico
        // de manipulación que la verificación tiene que rechazar.
        var tampered = ParseToken(
            CreateToken(
                HeaderHs256,
                """{"sub":"1234567890","name":"Atacante","iat":1516239022}""",
                Secret,
                HashAlgorithmName.SHA256,
                signatureOverride: token.RawSignature));

        var result = _verifier.Verify(tampered, Secret);

        Assert.Equal(VerificationStatus.Invalid, result.Status);
    }

    [Theory]
    [InlineData("HS256")]
    [InlineData("HS384")]
    [InlineData("HS512")]
    public void Verify_AlgoritmosHmacSoportadosConSecretoCorrecto_DevuelveValid(string algorithm)
    {
        var token = ParseToken(CreateTokenFor(algorithm));

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Valid, result.Status);
        Assert.Equal(algorithm, result.Algorithm);
    }

    [Theory]
    [InlineData("HS256")]
    [InlineData("HS384")]
    [InlineData("HS512")]
    public void Verify_AlgoritmosHmacSoportadosConSecretoIncorrecto_DevuelveInvalid(string algorithm)
    {
        var token = ParseToken(CreateTokenFor(algorithm));

        var result = _verifier.Verify(token, "secreto-equivocado");

        Assert.Equal(VerificationStatus.Invalid, result.Status);
    }

    [Fact]
    public void Verify_Hs384UsaLaFirmaDeSha384_NoLaDeSha256()
    {
        // Un verificador que ignorara el alg y siempre calculara SHA-256
        // pasaría el test de "secreto incorrecto" pero fallaría aquí.
        var payload = Payload;
        var header384 = """{"alg":"HS384","typ":"JWT"}""";
        var firmaSha256 = Sign($"{Encode(header384)}.{Encode(payload)}", Secret, HashAlgorithmName.SHA256);
        var token = ParseToken($"{Encode(header384)}.{Encode(payload)}.{firmaSha256}");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Invalid, result.Status);
    }

    [Fact]
    public void Verify_AlgNone_DevuelveUnsupportedAlgorithmConMensajeClaro()
    {
        var header = """{"alg":"none","typ":"JWT"}""";
        var token = ParseToken($"{Encode(header)}.{Encode(Payload)}.");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.UnsupportedAlgorithm, result.Status);
        Assert.NotNull(result.Message);
        Assert.Contains("sin firma", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_SinAlgEnElHeader_DevuelveUnsupportedAlgorithm()
    {
        var header = """{"typ":"JWT"}""";
        var token = ParseToken($"{Encode(header)}.{Encode(Payload)}.{Encode([1, 2, 3])}");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.UnsupportedAlgorithm, result.Status);
        Assert.NotNull(result.Message);
    }

    [Fact]
    public void Verify_Rs256_DevuelveUnsupportedAlgorithmYExplicaLaConfusionDeAlgoritmos()
    {
        var header = """{"alg":"RS256","typ":"JWT"}""";
        var token = ParseToken($"{Encode(header)}.{Encode(Payload)}.{Encode([10, 20, 30, 40])}");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.UnsupportedAlgorithm, result.Status);
        Assert.Equal("RS256", result.Algorithm);
        Assert.NotNull(result.Message);
        Assert.Contains("HMAC", result.Message, StringComparison.Ordinal);
        // El mensaje que ve el usuario debe nombrar el ataque, no solo decir
        // "no soportado": es la explicación que el CLI muestra.
        Assert.Contains("confusión de algoritmos", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("PS256")]
    [InlineData("ES256")]
    [InlineData("ES512")]
    [InlineData("EdDSA")]
    public void Verify_OtrosAlgoritmosAsimetricos_DevuelveUnsupportedAlgorithm(string algorithm)
    {
        var header = $$"""{"alg":"{{algorithm}}","typ":"JWT"}""";
        var token = ParseToken($"{Encode(header)}.{Encode(Payload)}.{Encode([1, 2, 3, 4])}");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.UnsupportedAlgorithm, result.Status);
        Assert.Equal(algorithm, result.Algorithm);
        Assert.NotNull(result.Message);
    }

    [Fact]
    public void Verify_AlgoritmoDesconocido_DevuelveUnsupportedAlgorithm()
    {
        var header = """{"alg":"INVENTADO42","typ":"JWT"}""";
        var token = ParseToken($"{Encode(header)}.{Encode(Payload)}.{Encode([1, 2, 3])}");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.UnsupportedAlgorithm, result.Status);
        Assert.NotNull(result.Message);
    }

    [Fact]
    public void Verify_SecretoNull_DevuelveNotAttempted()
    {
        var token = ParseToken(CreateToken(HeaderHs256, Payload, Secret, HashAlgorithmName.SHA256));

        var result = _verifier.Verify(token, null);

        Assert.Equal(VerificationStatus.NotAttempted, result.Status);
        // No se intentó verificar: no se puede decir que el token sea válido
        // ni inválido, y el mensaje debe dejarlo explícito.
        Assert.NotNull(result.Message);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("\t")]
    public void Verify_SecretoVacioOSoloEspacios_DevuelveMissingSecret(string secret)
    {
        var token = ParseToken(CreateToken(HeaderHs256, Payload, Secret, HashAlgorithmName.SHA256));

        var result = _verifier.Verify(token, secret);

        Assert.Equal(VerificationStatus.MissingSecret, result.Status);
        Assert.NotNull(result.Message);
    }

    [Fact]
    public void Verify_SecretoVacioNoValidaUnTokenFirmadoConClaveVacia()
    {
        // Un HMAC con clave vacía es calculable; si el verificador no
        // distinguiera "secreto vacío" de "secreto válido", este token
        // forjado pasaría como Valid.
        var token = ParseToken(CreateToken(HeaderHs256, Payload, string.Empty, HashAlgorithmName.SHA256));

        var result = _verifier.Verify(token, string.Empty);

        Assert.Equal(VerificationStatus.MissingSecret, result.Status);
    }

    [Theory]
    [InlineData("no-es-base64url!!")]
    [InlineData("***")]
    [InlineData("a")] // largo % 4 == 1: imposible en Base64Url
    public void Verify_FirmaNoEsBase64Url_DevuelveInvalidSinLanzar(string firmaRota)
    {
        // El parser del Domain ya rechazaría este token, así que la firma rota
        // se inyecta sobre un token bien formado: el verificador es el último
        // filtro y no debe confiar en que alguien validó antes.
        var token = ParseToken(CreateToken(HeaderHs256, Payload, Secret, HashAlgorithmName.SHA256)) with
        {
            RawSignature = firmaRota
        };

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Invalid, result.Status);
        Assert.NotNull(result.Message);
    }

    [Fact]
    public void Verify_FirmaDeLargoIncorrecto_DevuelveInvalidSinLanzar()
    {
        // Base64Url válido, pero 3 bytes en vez de los 32 que exige HS256.
        var token = ParseToken($"{Encode(HeaderHs256)}.{Encode(Payload)}.{Encode([1, 2, 3])}");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Invalid, result.Status);
        Assert.NotNull(result.Message);
        Assert.Contains("largo", result.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_TokenHs256SinSegmentoDeFirma_DevuelveInvalidSinLanzar()
    {
        var token = ParseToken($"{Encode(HeaderHs256)}.{Encode(Payload)}.");

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Invalid, result.Status);
    }

    [Fact]
    public void Verify_CalculaSobreElTextoOriginalDelToken_NoSobreElReSerializado()
    {
        // El JSON se envía con espacios y claves desordenadas a propósito: si
        // el verificador re-serializara header/payload, el HMAC cambiaría y
        // este token válido se rechazaría.
        var header = """{ "typ" : "JWT" , "alg" : "HS256" }""";
        var payload = """{ "name" : "Roque" , "sub" : "1234567890" }""";
        var token = ParseToken(CreateToken(header, payload, Secret, HashAlgorithmName.SHA256));

        var result = _verifier.Verify(token, Secret);

        Assert.Equal(VerificationStatus.Valid, result.Status);
    }

    [Fact]
    public void Verify_SecretoConEspaciosInteriores_NoSeRecorta()
    {
        // El secreto se usa tal cual (UTF-8): recortarlo cambiaría la clave y
        // rompería tokens legítimos emitidos con espacios en el secreto.
        const string secretoConEspacios = "  secreto con espacios  ";
        var token = ParseToken(CreateToken(HeaderHs256, Payload, secretoConEspacios, HashAlgorithmName.SHA256));

        Assert.Equal(VerificationStatus.Valid, _verifier.Verify(token, secretoConEspacios).Status);
        Assert.Equal(VerificationStatus.Invalid, _verifier.Verify(token, secretoConEspacios.Trim()).Status);
    }

    [Fact]
    public void Verify_NullToken_LanzaArgumentNullException()
    {
        // Un token null es un error de programación, no input del usuario:
        // debe fallar fuerte en vez de devolver un estado que lo disimule.
        Assert.Throws<ArgumentNullException>(() => _verifier.Verify(null!, Secret));
    }

    private static string CreateTokenFor(string algorithm) =>
        CreateToken(
            $$"""{"alg":"{{algorithm}}","typ":"JWT"}""",
            Payload,
            Secret,
            algorithm switch
            {
                "HS256" => HashAlgorithmName.SHA256,
                "HS384" => HashAlgorithmName.SHA384,
                "HS512" => HashAlgorithmName.SHA512,
                _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Algoritmo de test no previsto.")
            });

    /// <summary>
    /// Arma un JWT firmado: Base64Url(header) + "." + Base64Url(payload) y
    /// firma con HMAC sobre exactamente esa cadena. La firma se puede
    /// sobrescribir para construir tokens manipulados.
    /// </summary>
    private static string CreateToken(
        string headerJson,
        string payloadJson,
        string secret,
        HashAlgorithmName hashAlgorithm,
        string? signatureOverride = null)
    {
        var signingInput = $"{Encode(headerJson)}.{Encode(payloadJson)}";
        var signature = signatureOverride ?? Sign(signingInput, secret, hashAlgorithm);
        return $"{signingInput}.{signature}";
    }

    private static string Sign(string signingInput, string secret, HashAlgorithmName hashAlgorithm)
    {
        var key = Encoding.UTF8.GetBytes(secret);
        var data = Encoding.UTF8.GetBytes(signingInput);

        var mac = hashAlgorithm.Name switch
        {
            "SHA256" => HMACSHA256.HashData(key, data),
            "SHA384" => HMACSHA384.HashData(key, data),
            "SHA512" => HMACSHA512.HashData(key, data),
            _ => throw new ArgumentOutOfRangeException(nameof(hashAlgorithm), hashAlgorithm.Name, "Algoritmo de test no previsto.")
        };

        return Encode(mac);
    }

    /// <summary>Base64Url sin padding (RFC 4648 §5), como exige JOSE.</summary>
    private static string Encode(string value) => Encode(Encoding.UTF8.GetBytes(value));

    private static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    /// <summary>
    /// Parsea el token con el Domain para obtener el <see cref="JwtToken"/>.
    /// El parser es código ya existente y probado; si rechazara el token, el
    /// test debe fallar aquí y no más adelante.
    /// </summary>
    private static JwtToken ParseToken(string raw)
    {
        Assert.True(JwtParser.TryParse(raw, out var token, out var error), $"El token de test no parsea: {error?.Message}");
        return token!;
    }
}
