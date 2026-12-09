using System.Text.Json;

namespace JwtInspector.Cli.Tests;

/// <summary>
/// Pruebas de extremo a extremo del CLI sin lanzar procesos: se invoca
/// <see cref="CliApplication.RunAsync"/> con escritores y lectores en memoria.
/// </summary>
public sealed class CliApplicationTests
{
    /// <summary>
    /// Ejecuta el CLI capturando salida, error y entrada. Por defecto el stdin
    /// es un lector con contenido vacío.
    /// </summary>
    private static async Task<CliResult> RunAsync(string[] args, string? stdin = null)
    {
        using var stdout = new StringWriter();
        using var stderr = new StringWriter();
        using var input = new StringReader(stdin ?? string.Empty);

        var exitCode = await CliApplication.RunAsync(args, stdout, stderr, input);

        return new CliResult(exitCode, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public async Task TokenValidoSinSecreto_SaleConCeroYMuestraLosClaims()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync([token]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains(token[..24], result.Stdout);
        Assert.Contains("Header", result.Stdout);
        Assert.Contains("HS256", result.Stdout);
        Assert.Contains("Payload", result.Stdout);
        Assert.Contains("usuario-123", result.Stdout);
        Assert.Contains("api-alpha", result.Stdout);
        Assert.Contains("Firma", result.Stdout);
        Assert.Contains("no verificada", result.Stdout);
        Assert.Empty(result.Stderr);
    }

    [Fact]
    public async Task TokenConAlgNone_SaleConUnoYReportaHallazgoDeError()
    {
        var token = TestTokens.CreateAlgNoneToken();

        var result = await RunAsync([token]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("none", result.Stdout);
        Assert.Contains("[error]", result.Stdout);
    }

    [Fact]
    public async Task TokenMalformado_SaleConDosYExplicaElError()
    {
        var result = await RunAsync(["esto-no-es-un-jwt"]);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("Error", result.Stderr);
        Assert.Empty(result.Stdout);
    }

    [Fact]
    public async Task ModoJson_EmiteUnJsonParseableConElContratoEsperado()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync([token, "--json"]);

        Assert.Equal(0, result.ExitCode);

        using var document = JsonDocument.Parse(result.Stdout);
        var root = document.RootElement;

        Assert.Equal(JsonValueKind.Object, root.GetProperty("header").ValueKind);
        Assert.Equal("HS256", root.GetProperty("header").GetProperty("alg").GetString());

        Assert.Equal(JsonValueKind.Object, root.GetProperty("payload").ValueKind);
        Assert.Equal("usuario-123", root.GetProperty("payload").GetProperty("sub").GetString());

        Assert.Equal("NotAttempted", root.GetProperty("verification").GetProperty("status").GetString());
        Assert.Equal(JsonValueKind.Array, root.GetProperty("findings").ValueKind);
    }

    [Fact]
    public async Task ModoJson_IncluyeCodigoSeveridadYMensajeEnCadaHallazgo()
    {
        var token = TestTokens.CreateAlgNoneToken();

        var result = await RunAsync([token, "--json"]);

        Assert.Equal(1, result.ExitCode);

        using var document = JsonDocument.Parse(result.Stdout);
        var findings = document.RootElement.GetProperty("findings");

        Assert.True(findings.GetArrayLength() > 0, "Se esperaba al menos un hallazgo para alg=none.");

        var first = findings[0];
        Assert.False(string.IsNullOrWhiteSpace(first.GetProperty("code").GetString()));
        Assert.False(string.IsNullOrWhiteSpace(first.GetProperty("message").GetString()));

        var severities = findings.EnumerateArray()
            .Select(finding => finding.GetProperty("severity").GetString())
            .ToList();

        Assert.Contains("Error", severities);
    }

    [Fact]
    public async Task Ayuda_SaleConCeroYDocumentaOpcionesYCodigosDeSalida()
    {
        var result = await RunAsync(["--help"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("Uso:", result.Stdout);
        Assert.Contains("--secret", result.Stdout);
        Assert.Contains("--json", result.Stdout);
        Assert.Contains("--no-stdin", result.Stdout);
        Assert.Contains("Códigos de salida:", result.Stdout);
    }

    [Fact]
    public async Task Version_SaleConCeroYMuestraElNombreDelPrograma()
    {
        var result = await RunAsync(["--version"]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("jwt-inspector", result.Stdout);
    }

    [Fact]
    public async Task SecretoCorrecto_MarcaLaFirmaComoValida()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync([token, "--secret", TestTokens.Secret]);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("válida", result.Stdout);
        Assert.DoesNotContain("inválida", result.Stdout);
    }

    [Fact]
    public async Task SecretoIncorrecto_ReportaFirmaInvalidaYSaleConUno()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync([token, "--secret", TestTokens.WrongSecret]);

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("inválida", result.Stdout);
        Assert.Contains("Firma", result.Stdout);
    }

    [Fact]
    public async Task SinTokenLeElTokenDeStdin()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync([], stdin: token + "\n");

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("usuario-123", result.Stdout);
    }

    [Fact]
    public async Task SinTokenYConNoStdin_MuestraAyudaYSaleConDos()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync(["--no-stdin"], stdin: token);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("no se recibió ningún token", result.Stderr, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Uso:", result.Stdout);
    }

    [Fact]
    public async Task OpcionDesconocida_EsUnErrorDeUso()
    {
        var result = await RunAsync(["--inventada"]);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("Opción desconocida", result.Stderr);
    }

    [Fact]
    public async Task SecretSinValor_EsUnErrorDeUso()
    {
        var token = TestTokens.CreateHs256Token();

        var result = await RunAsync([token, "--secret"]);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("--secret", result.Stderr);
    }

    /// <summary>Resultado capturado de una ejecución del CLI.</summary>
    private sealed record CliResult(int ExitCode, string Stdout, string Stderr);
}
