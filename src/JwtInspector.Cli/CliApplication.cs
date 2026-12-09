using JwtInspector.Analysis;
using JwtInspector.Domain;
using JwtInspector.Security;

namespace JwtInspector.Cli;

/// <summary>
/// Códigos de salida del CLI. Son parte del contrato público: los scripts
/// dependen de ellos, así que no deben cambiar sin actualizar la ayuda.
/// </summary>
internal static class ExitCodes
{
    /// <summary>Token inspeccionado sin hallazgos Error y, si se verificó, con firma válida.</summary>
    public const int Success = 0;

    /// <summary>Hay hallazgos con <see cref="Severity.Error"/> o la firma verificada es inválida.</summary>
    public const int Findings = 1;

    /// <summary>Token inválido (no parseable) o error de uso en los argumentos.</summary>
    public const int Usage = 2;
}

/// <summary>
/// Punto de entrada lógico del CLI.
///
/// Todo el flujo vive en <see cref="RunAsync"/> y recibe los flujos de entrada
/// y salida como parámetros, de modo que las pruebas puedan ejercitarlo sin
/// lanzar un proceso externo.
/// </summary>
public static class CliApplication
{
    /// <summary>
    /// Inspecciona un JWT e informa el resultado.
    ///
    /// Contrato de códigos de salida:
    /// <list type="bullet">
    ///   <item><description>0: sin hallazgos de gravedad Error y firma válida (o no verificada).</description></item>
    ///   <item><description>1: al menos un hallazgo Error o firma verificada inválida.</description></item>
    ///   <item><description>2: token inválido, error de uso, o ausencia de token sin stdin.</description></item>
    /// </list>
    /// </summary>
    /// <param name="args">Argumentos de la línea de comandos, sin el nombre del programa.</param>
    /// <param name="stdout">Salida estándar: informe humano o JSON.</param>
    /// <param name="stderr">Salida de error: mensajes de uso y de parseo.</param>
    /// <param name="stdin">Entrada estándar: fuente alternativa del token.</param>
    /// <returns>El código de salida del proceso.</returns>
    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        TextReader stdin)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);
        ArgumentNullException.ThrowIfNull(stdin);

        var options = CliOptions.Parse(args);

        // La ayuda y la versión ganan a cualquier otro argumento: es lo que
        // espera quien escribe `jwt-inspector --help` con basura alrededor.
        if (options.ShowHelp)
        {
            stdout.WriteLine(HelpText.Usage);
            return ExitCodes.Success;
        }

        if (options.ShowVersion)
        {
            stdout.WriteLine(HelpText.VersionLine());
            return ExitCodes.Success;
        }

        if (options.Error is not null)
        {
            stderr.WriteLine($"Error: {options.Error}");
            stderr.WriteLine($"Probá con: {HelpText.ProgramName} --help");
            return ExitCodes.Usage;
        }

        var token = options.Token;

        if (token is null)
        {
            token = await TryReadTokenFromStdinAsync(stdin, options.NoStdin);

            if (token is null)
            {
                stderr.WriteLine("Error: no se recibió ningún token (ni como argumento ni por stdin).");
                stderr.WriteLine();
                stdout.WriteLine(HelpText.Usage);
                return ExitCodes.Usage;
            }
        }

        if (!JwtParser.TryParse(token, out var parsed, out var parseError) || parsed is null)
        {
            stderr.WriteLine($"Error: {parseError?.Message ?? "No se pudo interpretar el token."}");
            stderr.WriteLine("Verificá que sea un JWT completo y sin caracteres de más.");
            return ExitCodes.Usage;
        }

        var now = DateTimeOffset.UtcNow;
        var report = Inspect(parsed, options.Secret, now);

        if (options.Json)
        {
            JsonReportWriter.Write(report, stdout);
        }
        else
        {
            var palette = ResolvePalette(options.NoColor, stdout);
            new HumanReportWriter(stdout, palette, now).Write(report);
        }

        return report.HasErrors || report.Verification.Status == VerificationStatus.Invalid
            ? ExitCodes.Findings
            : ExitCodes.Success;
    }

    /// <summary>
    /// Composition root mínimo: instancia el analizador y el verificador
    /// concretos y construye el informe. Se separa para poder reutilizarlo
    /// (y para dejar claro que los puertos los implementa otro ensamblado).
    /// </summary>
    private static InspectionReport Inspect(JwtToken token, string? secret, DateTimeOffset now)
    {
        ITokenAnalyzer analyzer = new ClaimAnalyzer();
        ISignatureVerifier verifier = new HmacSignatureVerifier();

        IReadOnlyList<Finding> findings = analyzer.Analyze(token, now);
        var verification = verifier.Verify(token, secret);

        return new InspectionReport(token, findings, verification);
    }

    /// <summary>
    /// Decide si la salida admite colores: nunca en archivos o pipes, nunca
    /// con <c>--no-color</c> ni con la variable de entorno <c>NO_COLOR</c>.
    /// Un <see cref="TextWriter"/> distinto de <see cref="Console.Out"/> se
    /// trata como redirigido (es el caso de los tests).
    /// </summary>
    private static AnsiPalette ResolvePalette(bool noColor, TextWriter stdout)
    {
        if (noColor)
        {
            return AnsiPalette.Plain;
        }

        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR")))
        {
            return AnsiPalette.Plain;
        }

        var redirected = !ReferenceEquals(stdout, Console.Out) || Console.IsOutputRedirected;
        return redirected ? AnsiPalette.Plain : AnsiPalette.Color;
    }

    /// <summary>
    /// Lee el token de stdin si parece haber entrada redirigida. Un
    /// <see cref="TextReader"/> provisto por el llamador se considera
    /// redirigido: solo se consulta <see cref="Console.IsInputRedirected"/>
    /// cuando el lector es realmente <see cref="Console.In"/>, para no
    /// quedarse bloqueado esperando a que alguien teclee en una terminal.
    /// </summary>
    private static async Task<string?> TryReadTokenFromStdinAsync(TextReader stdin, bool noStdin)
    {
        if (noStdin)
        {
            return null;
        }

        var redirected = !ReferenceEquals(stdin, Console.In) || Console.IsInputRedirected;
        if (!redirected)
        {
            return null;
        }

        string content;
        try
        {
            content = await stdin.ReadToEndAsync();
        }
        catch (IOException)
        {
            return null;
        }

        var trimmed = content.Trim();
        return trimmed.Length == 0 ? null : trimmed;
    }
}
