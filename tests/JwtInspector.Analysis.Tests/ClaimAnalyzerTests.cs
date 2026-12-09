using JwtInspector.Domain;

namespace JwtInspector.Analysis.Tests;

/// <summary>
/// Tests del <see cref="ClaimAnalyzer"/>. Todos usan la misma hora fija
/// (<see cref="Now"/>) para evaluar exp/iat/nbf y así no depender del reloj:
/// el analizador recibe <c>now</c> como parámetro justamente para esto.
/// Los tokens se arman con <see cref="TokenFactory"/>, o sea JSON real
/// codificado en Base64Url y pasado por <c>JwtParser.TryParse</c>.
/// </summary>
public sealed class ClaimAnalyzerTests
{
    /// <summary>Instante de referencia: 2024-06-15 12:00:00 UTC.</summary>
    private static readonly DateTimeOffset Now = new(2024, 6, 15, 12, 0, 0, TimeSpan.Zero);

    private readonly ClaimAnalyzer _analyzer = new();

    [Fact]
    public void AlgNone_ProduceErrorAlgNone()
    {
        var token = TokenFactory.FromPayload(
            HealthyPayload(),
            TokenFactory.Json(new { alg = "none", typ = "JWT" }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "alg_none");
        Assert.Equal(Severity.Error, finding.Severity);
    }

    [Fact]
    public void AlgAusente_ProduceErrorAlgMissing()
    {
        var token = TokenFactory.FromPayload(
            HealthyPayload(),
            TokenFactory.Json(new { typ = "JWT" }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "alg_missing");
        Assert.Equal(Severity.Error, finding.Severity);
    }

    [Fact]
    public void TokenSinSegmentoDeFirma_ProduceErrorUnsignedToken()
    {
        var token = TokenFactory.FromPayload(HealthyPayload(), withSignature: false);

        // Un token de 2 segmentos puede incluso declarar HS256: lo que importa
        // es que no hay firma que verificar.
        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "unsigned_token");
        Assert.Equal(Severity.Error, finding.Severity);
        Assert.False(token.HasSignature);
    }

    [Fact]
    public void TokenExpirado_ProduceWarningConLaFecha()
    {
        var exp = Now.AddHours(-3);
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            exp = exp.ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "token_expired");
        Assert.Equal(Severity.Warning, finding.Severity);
        // El mensaje debe incluir la fecha de expiración concreta.
        Assert.Contains("2024-06-15 09:00:00 UTC", finding.Message);
    }

    [Fact]
    public void SinExp_ProduceWarningMissingExp()
    {
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "missing_exp");
        Assert.Equal(Severity.Warning, finding.Severity);
    }

    [Fact]
    public void NbfEnElFuturo_ProduceWarningNotYetValid()
    {
        var nbf = Now.AddMinutes(10);
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
            nbf = nbf.ToUnixTimeSeconds(),
            exp = Now.AddHours(1).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "not_yet_valid");
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("2024-06-15 12:10:00 UTC", finding.Message);
    }

    [Fact]
    public void IatEnElFuturo_ProduceWarningIssuedInFuture()
    {
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddMinutes(30).ToUnixTimeSeconds(),
            exp = Now.AddHours(2).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "issued_in_future");
        Assert.Equal(Severity.Warning, finding.Severity);
    }

    [Fact]
    public void VidaMayorA24Horas_ProduceWarningLongLifetimeConHoras()
    {
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddHours(-1).ToUnixTimeSeconds(),
            exp = Now.AddHours(30).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "long_lifetime");
        Assert.Equal(Severity.Warning, finding.Severity);
        // La vida total es 31 horas y el mensaje debe indicarlo.
        Assert.Contains("31.0 h", finding.Message);
    }

    [Fact]
    public void VidaDe24HorasJustas_NoProduceLongLifetime()
    {
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddHours(-1).ToUnixTimeSeconds(),
            exp = Now.AddHours(23).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        Assert.DoesNotContain(findings, f => f.Code == "long_lifetime");
    }

    [Fact]
    public void AudEIssFaltantes_ProducenSusWarnings()
    {
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
            exp = Now.AddHours(1).ToUnixTimeSeconds()
        }));

        var findings = _analyzer.Analyze(token, Now);

        Assert.Single(findings, f => f.Code == "missing_aud" && f.Severity == Severity.Warning);
        Assert.Single(findings, f => f.Code == "missing_iss" && f.Severity == Severity.Warning);
    }

    [Fact]
    public void AudVacia_ProduceWarningEmptyAud()
    {
        // 'aud' presente pero sin strings usables: es distinto de "falta aud".
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
            exp = Now.AddHours(1).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = Array.Empty<string>()
        }));

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "empty_aud");
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.DoesNotContain(findings, f => f.Code == "missing_aud");
    }

    [Fact]
    public void TypInesperado_ProduceWarningUnexpectedTyp()
    {
        var token = TokenFactory.Create(
            TokenFactory.Json(new { alg = "HS256", typ = "at+jwt" }),
            HealthyPayload());

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "unexpected_typ");
        Assert.Equal(Severity.Warning, finding.Severity);
        Assert.Contains("at+jwt", finding.Message);
    }

    [Theory]
    [InlineData("JWT")]
    [InlineData("jwt")]
    [InlineData("Jwt")]
    public void TypJwt_NoProduceUnexpectedTyp(string typ)
    {
        var token = TokenFactory.Create(
            TokenFactory.Json(new { alg = "HS256", typ }),
            HealthyPayload());

        var findings = _analyzer.Analyze(token, Now);

        Assert.DoesNotContain(findings, f => f.Code == "unexpected_typ");
    }

    [Fact]
    public void HeaderConCrit_ProduceWarningUnsupportedCrit()
    {
        var token = TokenFactory.Create(
            TokenFactory.Json(new { alg = "HS256", typ = "JWT", crit = new[] { "exp" } }),
            HealthyPayload());

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "unsupported_crit");
        Assert.Equal(Severity.Warning, finding.Severity);
    }

    [Theory]
    [InlineData("jku")]
    [InlineData("x5u")]
    public void HeaderConUrlDeClaves_ProduceWarningExternalKeyUrl(string headerName)
    {
        var header = headerName == "jku"
            ? TokenFactory.Json(new { alg = "RS256", typ = "JWT", jku = "https://evil.example/jwks.json" })
            : TokenFactory.Json(new { alg = "RS256", typ = "JWT", x5u = "https://evil.example/cert.pem" });

        var token = TokenFactory.Create(header, HealthyPayload());

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == "external_key_url");
        Assert.Equal(Severity.Warning, finding.Severity);
        // El mensaje debe nombrar el claim que originó la advertencia.
        Assert.Contains(headerName, finding.Message);
    }

    [Theory]
    [InlineData("exp")]
    [InlineData("iat")]
    [InlineData("nbf")]
    public void NumericDateNoNumerico_ProduceWarningInvalidNumericDate(string claim)
    {
        var payload = claim switch
        {
            "exp" => TokenFactory.Json(new
            {
                iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
                exp = "proximamente",
                iss = "https://issuer.example",
                aud = "mi-api"
            }),
            "iat" => TokenFactory.Json(new
            {
                iat = new[] { 1, 2 },
                exp = Now.AddHours(1).ToUnixTimeSeconds(),
                iss = "https://issuer.example",
                aud = "mi-api"
            }),
            _ => TokenFactory.Json(new
            {
                iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
                nbf = "ayer",
                exp = Now.AddHours(1).ToUnixTimeSeconds(),
                iss = "https://issuer.example",
                aud = "mi-api"
            })
        };

        var token = TokenFactory.FromPayload(payload);

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings, f => f.Code == $"invalid_numeric_date_{claim}");
        Assert.Equal(Severity.Warning, finding.Severity);
    }

    [Fact]
    public void IncoherenciaExpAntesDeIat_ProduceWarningExpBeforeIat()
    {
        var token = TokenFactory.FromPayload(TokenFactory.Json(new
        {
            iat = Now.AddMinutes(-1).ToUnixTimeSeconds(),
            exp = Now.AddMinutes(-30).ToUnixTimeSeconds(),
            iss = "https://issuer.example",
            aud = "mi-api"
        }));

        var findings = _analyzer.Analyze(token, Now);

        Assert.Single(findings, f => f.Code == "exp_before_iat" && f.Severity == Severity.Warning);
    }

    [Fact]
    public void TokenSano_DevuelveUnUnicoFindingInfoNoIssuesDetected()
    {
        var token = TokenFactory.FromPayload(HealthyPayload());

        var findings = _analyzer.Analyze(token, Now);

        var finding = Assert.Single(findings);
        Assert.Equal("no_issues_detected", finding.Code);
        Assert.Equal(Severity.Info, finding.Severity);
        Assert.False(string.IsNullOrWhiteSpace(finding.Message));
    }

    [Fact]
    public void ElOrdenEsDeterminista_ErroresPrimeroLuegoWarnings()
    {
        // Token con un error (alg none) y tres advertencias (sin exp, sin aud,
        // sin iss): el orden esperado es por gravedad y, dentro de cada
        // gravedad, por orden de evaluación de las reglas.
        var token = TokenFactory.FromPayload(
            TokenFactory.Json(new { sub = "usuario-1" }),
            TokenFactory.Json(new { alg = "none", typ = "JWT" }));

        var expected = new[] { "alg_none", "missing_exp", "missing_aud", "missing_iss" };

        var first = _analyzer.Analyze(token, Now);
        var second = _analyzer.Analyze(token, Now);

        Assert.Equal(expected, first.Select(f => f.Code));
        // Dos ejecuciones sobre el mismo token devuelven exactamente lo mismo.
        Assert.Equal(first.Select(f => f.Code), second.Select(f => f.Code));

        // Y la gravedad nunca va en orden descendente: Error < Warning < Info.
        var severities = first.Select(f => (int)f.Severity).ToList();
        Assert.Equal(severities.OrderByDescending(value => value), severities);
    }

    /// <summary>
    /// Payload que no dispara ninguna regla: exp/iat/nbf coherentes con
    /// <see cref="Now"/>, audiencia y emisor presentes y vida corta.
    /// </summary>
    private static string HealthyPayload() => TokenFactory.Json(new
    {
        iss = "https://issuer.example",
        sub = "usuario-1",
        aud = new[] { "mi-api", "otra-api" },
        iat = Now.AddMinutes(-5).ToUnixTimeSeconds(),
        nbf = Now.AddMinutes(-5).ToUnixTimeSeconds(),
        exp = Now.AddMinutes(55).ToUnixTimeSeconds(),
        jti = "id-unico"
    });
}
