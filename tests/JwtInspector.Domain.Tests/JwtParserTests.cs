using JwtInspector.Domain;

namespace JwtInspector.Domain.Tests;

/// <summary>
/// Tests del parser, que es la base de todo: si decodifica mal, el análisis
/// y la verificación trabajan sobre datos incorrectos. Cubren estructura,
/// Base64Url (incluido el alfabeto urlsafe y el padding) y JSON inválido.
/// </summary>
public sealed class JwtParserTests
{
    /// <summary>Codifica un JSON como Base64Url sin padding, como exige JWS.</summary>
    private static string Encode(string json) =>
        Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(json))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static string Token(string header, string payload, string? signature = "sig") =>
        signature is null
            ? $"{Encode(header)}.{Encode(payload)}"
            : $"{Encode(header)}.{Encode(payload)}.{Encode(signature)}";

    [Fact]
    public void TryParse_DecodificaUnTokenDeTresSegmentos()
    {
        var raw = Token("""{"alg":"HS256","typ":"JWT"}""", """{"sub":"abc","exp":1700000000}""");

        Assert.True(JwtParser.TryParse(raw, out var token, out var error));

        Assert.Null(error);
        Assert.Equal("HS256", token!.Header.Algorithm);
        Assert.Equal("JWT", token.Header.Type);
        Assert.Equal("abc", token.Payload.Subject);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000), token.Payload.ExpiresAt);
        Assert.True(token.HasSignature);
        Assert.Equal(raw, token.Raw);
    }

    [Fact]
    public void TryParse_AceptaDosSegmentosSinFirma()
    {
        var raw = Token("""{"alg":"none"}""", """{"sub":"abc"}""", signature: null);

        Assert.True(JwtParser.TryParse(raw, out var token, out _));
        Assert.False(token!.HasSignature);
    }

    [Fact]
    public void TryParse_ConservaLosSegmentosOriginalesParaFirmar()
    {
        var raw = Token("""{"alg":"HS256"}""", """{"sub":"abc"}""");

        JwtParser.TryParse(raw, out var token, out _);

        var parts = raw.Split('.');
        Assert.Equal($"{parts[0]}.{parts[1]}", token!.SigningInput);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void TryParse_TokenVacio_DevuelveEmptyToken(string raw)
    {
        Assert.False(JwtParser.TryParse(raw, out var token, out var error));
        Assert.Null(token);
        Assert.Equal(JwtErrorCode.EmptyToken, error!.Code);
    }

    [Theory]
    [InlineData("solo-un-segmento")]
    [InlineData("a.b.c.d")]
    public void TryParse_CantidadDeSegmentosInvalida_DevuelveInvalidStructure(string raw)
    {
        Assert.False(JwtParser.TryParse(raw, out _, out var error));
        Assert.Equal(JwtErrorCode.InvalidStructure, error!.Code);
    }

    [Fact]
    public void TryParse_Base64Invalido_DevuelveInvalidBase64Url()
    {
        Assert.False(JwtParser.TryParse("ñandú.ñandú", out _, out var error));
        Assert.Equal(JwtErrorCode.InvalidBase64Url, error!.Code);
    }

    [Fact]
    public void TryParse_JsonInvalido_DevuelveInvalidJson()
    {
        var raw = $"{Encode("{no es json")}.{Encode("""{"sub":"abc"}""")}";

        Assert.False(JwtParser.TryParse(raw, out _, out var error));
        Assert.Equal(JwtErrorCode.InvalidJson, error!.Code);
    }

    [Fact]
    public void TryParse_JsonQueNoEsObjeto_DevuelveInvalidJson()
    {
        var raw = $"{Encode("""[1,2,3]""")}.{Encode("""{"sub":"abc"}""")}";

        Assert.False(JwtParser.TryParse(raw, out _, out var error));
        Assert.Equal(JwtErrorCode.InvalidJson, error!.Code);
    }

    [Fact]
    public void TryParse_RecortaEspaciosAlrededorDelToken()
    {
        var raw = Token("""{"alg":"HS256"}""", """{"sub":"abc"}""");

        Assert.True(JwtParser.TryParse($"\n  {raw}  \n", out var token, out _));
        Assert.Equal("abc", token!.Payload.Subject);
    }

    [Theory]
    [InlineData("YQ", new byte[] { 0x61 })]              // "a" sin padding
    [InlineData("YWI", new byte[] { 0x61, 0x62 })]       // "ab"
    [InlineData("YWJj", new byte[] { 0x61, 0x62, 0x63 })] // "abc"
    public void TryDecodeSegment_DecodificaBase64UrlSinPadding(string segment, byte[] expected)
    {
        Assert.True(JwtParser.TryDecodeSegment(segment, out var bytes));
        Assert.Equal(expected, bytes);
    }

    [Fact]
    public void TryDecodeSegment_ComprendeElAlfabetoUrlsafe()
    {
        // 0xFB 0xFF produce "+/=" en Base64 estándar: aquí debe venir "-_".
        var bytes = new byte[] { 0xFB, 0xFF };
        var standard = Convert.ToBase64String(bytes);
        var urlsafe = standard.Replace('+', '-').Replace('/', '_').TrimEnd('=');

        Assert.True(JwtParser.TryDecodeSegment(urlsafe, out var decoded));
        Assert.Equal(bytes, decoded);
    }

    [Fact]
    public void TryDecodeSegment_LongitudImposible_DevuelveFalse()
    {
        Assert.False(JwtParser.TryDecodeSegment("abcde", out var bytes));
        Assert.Empty(bytes);
    }
}
