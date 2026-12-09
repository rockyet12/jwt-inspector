using System.Globalization;
using System.Text.Json;
using JwtInspector.Domain;

namespace JwtInspector.Cli;

/// <summary>
/// Renderiza un <see cref="InspectionReport"/> para una terminal humana.
///
/// La salida se organiza en cuatro secciones —Header, Payload, Firma y
/// Hallazgos— con sangría de dos espacios y un veredicto final. Los colores
/// llegan inyectados por <see cref="AnsiPalette"/>, así que esta clase no
/// decide nada sobre terminales ni redirecciones.
/// </summary>
internal sealed class HumanReportWriter
{
    private const string Indent = "  ";
    private const string DateFormat = "yyyy-MM-dd HH:mm:ss 'UTC'";

    private readonly TextWriter _output;
    private readonly AnsiPalette _palette;
    private readonly DateTimeOffset _now;

    /// <summary>
    /// Crea el escritor. <paramref name="now"/> se usa para decidir si los
    /// claims temporales (<c>iat</c>, <c>nbf</c>, <c>exp</c>) están vigentes.
    /// </summary>
    public HumanReportWriter(TextWriter output, AnsiPalette palette, DateTimeOffset now)
    {
        _output = output;
        _palette = palette;
        _now = now;
    }

    /// <summary>Escribe el informe completo seguido de una línea en blanco final.</summary>
    public void Write(InspectionReport report)
    {
        WriteTokenSummary(report.Token);
        _output.WriteLine();

        WriteHeader(report.Token.Header);
        _output.WriteLine();

        WritePayload(report.Token.Payload);
        _output.WriteLine();

        WriteVerification(report.Verification);
        _output.WriteLine();

        WriteFindings(report.Findings);
        _output.WriteLine();

        WriteVerdict(report);
    }

    private void WriteTokenSummary(JwtToken token)
    {
        var segments = token.HasSignature ? "3 segmentos · firma presente" : "2 segmentos · sin firma";
        _output.WriteLine(_palette.Bold($"jwt-inspector · {segments}"));

        // El token completo es útil para copiar y comparar, pero ocupa mucho:
        // se recorta el centro cuando es largo.
        _output.WriteLine($"{Indent}Token: {_palette.Dim(Shorten(token.Raw))}");
    }

    private void WriteHeader(JwtHeader header)
    {
        _output.WriteLine(_palette.Bold("Header"));

        if (header.Claims.Count == 0)
        {
            _output.WriteLine($"{Indent}(sin claims)");
            return;
        }

        var width = NameWidth(header.Claims.Keys);
        foreach (var (name, value) in header.Claims)
        {
            _output.WriteLine($"{Indent}{_palette.Cyan(name.PadRight(width))}  {FormatScalar(value)}");
        }
    }

    private void WritePayload(JwtPayload payload)
    {
        _output.WriteLine(_palette.Bold("Payload"));

        if (payload.Claims.Count == 0)
        {
            _output.WriteLine($"{Indent}(sin claims)");
            return;
        }

        var width = NameWidth(payload.Claims.Keys);
        foreach (var (name, value) in payload.Claims)
        {
            var paddedName = _palette.Cyan(name.PadRight(width));

            if (TryFormatDate(name, value, out var dateText))
            {
                _output.WriteLine($"{Indent}{paddedName}  {dateText}");
                continue;
            }

            if (value.ValueKind == JsonValueKind.Array)
            {
                WriteArray(name, value);
                continue;
            }

            _output.WriteLine($"{Indent}{paddedName}  {FormatScalar(value)}");
        }
    }

    /// <summary>
    /// Los claims <c>aud</c> y otros arrays se muestran como lista con guiones:
    /// un array aplanado en una línea se vuelve ilegible en la terminal.
    /// </summary>
    private void WriteArray(string name, JsonElement array)
    {
        if (array.GetArrayLength() == 0)
        {
            _output.WriteLine($"{Indent}{_palette.Cyan(name)}  (lista vacía)");
            return;
        }

        _output.WriteLine($"{Indent}{_palette.Cyan(name)}");
        foreach (var item in array.EnumerateArray())
        {
            _output.WriteLine($"{Indent}{Indent}- {FormatScalar(item)}");
        }
    }

    private void WriteVerification(SignatureVerification verification)
    {
        _output.WriteLine(_palette.Bold("Firma"));

        (string text, AnsiColor color) = verification.Status switch
        {
            VerificationStatus.Valid => ("válida", AnsiColor.Green),
            VerificationStatus.Invalid => ("inválida", AnsiColor.Red),
            VerificationStatus.UnsupportedAlgorithm => ("algoritmo no soportado", AnsiColor.Yellow),
            VerificationStatus.MissingSecret => ("falta el secreto", AnsiColor.Yellow),
            _ => ("no verificada", AnsiColor.Yellow)
        };

        _output.WriteLine($"{Indent}Algoritmo: {verification.Algorithm}");
        _output.WriteLine($"{Indent}Estado:    {_palette.Paint(color, text)}");

        if (!string.IsNullOrWhiteSpace(verification.Message))
        {
            _output.WriteLine($"{Indent}Detalle:   {verification.Message}");
        }

        if (verification.Status == VerificationStatus.NotAttempted)
        {
            _output.WriteLine($"{Indent}{_palette.Dim("Sugerencia: usá --secret <secreto> para verificar una firma HMAC.")}");
        }
    }

    private void WriteFindings(IReadOnlyList<Finding> findings)
    {
        _output.WriteLine(_palette.Bold("Hallazgos"));

        if (findings.Count == 0)
        {
            _output.WriteLine($"{Indent}{_palette.Green("✔")} Sin hallazgos: no se detectaron problemas.");
            return;
        }

        foreach (var finding in findings)
        {
            (string icon, string label, AnsiColor color) = finding.Severity switch
            {
                Severity.Error => ("✖", "error", AnsiColor.Red),
                Severity.Warning => ("▲", "advertencia", AnsiColor.Yellow),
                _ => ("ℹ", "info", AnsiColor.Cyan)
            };

            _output.WriteLine(
                $"{Indent}{_palette.Paint(color, icon)} {_palette.Dim($"[{label}]")} "
                + $"{_palette.Paint(color, finding.Code)} {finding.Message}");
        }
    }

    private void WriteVerdict(InspectionReport report)
    {
        if (report.HasErrors)
        {
            _output.WriteLine(_palette.Red("Resultado: el token tiene hallazgos de error."));
            return;
        }

        if (report.Verification.Status == VerificationStatus.Invalid)
        {
            _output.WriteLine(_palette.Red("Resultado: la firma del token no es válida."));
            return;
        }

        if (report.HasWarnings)
        {
            _output.WriteLine(_palette.Yellow("Resultado: sin errores, pero revisá las advertencias."));
            return;
        }

        _output.WriteLine(_palette.Green("Resultado: sin problemas detectados."));
    }

    /// <summary>
    /// Traduce <c>iat</c>, <c>nbf</c> y <c>exp</c> a fecha legible más un
    /// veredicto relativo a <c>now</c> ("válido", "vencido", "aún no válido").
    /// </summary>
    private bool TryFormatDate(string name, JsonElement value, out string text)
    {
        text = string.Empty;

        if (name is not ("iat" or "nbf" or "exp") || value.ValueKind != JsonValueKind.Number)
        {
            return false;
        }

        if (!value.TryGetInt64(out var seconds))
        {
            return false;
        }

        DateTimeOffset moment;
        try
        {
            moment = DateTimeOffset.FromUnixTimeSeconds(seconds);
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }

        var stamp = moment.ToUniversalTime().ToString(DateFormat, CultureInfo.InvariantCulture);

        switch (name)
        {
            case "exp" when moment <= _now:
                text = $"{stamp} ({_palette.Red("vencido")}, {_palette.Dim($"hace {Humanize(_now - moment)}")})";
                return true;

            case "exp":
                text = $"{stamp} ({_palette.Green("válido")}, {_palette.Dim($"vence en {Humanize(moment - _now)}")})";
                return true;

            case "nbf" when moment > _now:
                text = $"{stamp} ({_palette.Yellow("aún no válido")}, {_palette.Dim($"en {Humanize(moment - _now)}")})";
                return true;

            case "nbf":
                text = $"{stamp} ({_palette.Green("válido")})";
                return true;

            default:
                text = $"{stamp} {_palette.Dim($"(emitido hace {Humanize(_now - moment)})")}";
                return true;
        }
    }

    /// <summary>
    /// Convierte una duración en una expresión corta y legible, con coma
    /// decimal para respetar la convención del español.
    /// </summary>
    private static string Humanize(TimeSpan span)
    {
        var value = span.Duration();

        if (value.TotalMinutes < 1)
        {
            return Plural(value.TotalSeconds, "segundo");
        }

        if (value.TotalHours < 1)
        {
            return Plural(value.TotalMinutes, "minuto");
        }

        if (value.TotalDays < 1)
        {
            return Plural(value.TotalHours, "hora");
        }

        if (value.TotalDays < 30)
        {
            return Plural(value.TotalDays, "día");
        }

        if (value.TotalDays < 365)
        {
            return Plural(value.TotalDays / 30, "mes");
        }

        return Plural(value.TotalDays / 365, "año");
    }

    private static string Plural(double amount, string unit)
    {
        // Un decimal basta por debajo de 10; por encima, el detalle sobra.
        var rounded = amount < 10 ? Math.Round(amount, 1) : Math.Round(amount);
        var label = rounded == 1 ? unit : unit + "s";
        var text = rounded.ToString("0.#", CultureInfo.InvariantCulture).Replace('.', ',');
        return $"{text} {label}";
    }

    /// <summary>Ancho de columna para alinear los nombres de claim.</summary>
    private static int NameWidth(IEnumerable<string> names) =>
        names.Aggregate(0, (width, name) => Math.Max(width, name.Length));

    /// <summary>
    /// Formatea un valor JSON de forma compacta: strings sin comillas, números
    /// y booleanos tal cual, y objetos/arrays anidados como JSON en una línea.
    /// </summary>
    private static string FormatScalar(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.String => value.GetString() ?? string.Empty,
        JsonValueKind.Number => value.GetRawText(),
        JsonValueKind.True => "true",
        JsonValueKind.False => "false",
        JsonValueKind.Null or JsonValueKind.Undefined => "null",
        _ => JsonSerializer.Serialize(value, JsonReportWriter.Options)
    };

    /// <summary>
    /// Recorta tokens largos dejando visibles el inicio y el final, que es
    /// donde están el header y la firma.
    /// </summary>
    private static string Shorten(string token)
    {
        const int head = 32;
        const int tail = 12;

        if (token.Length <= head + tail + 3)
        {
            return token;
        }

        return string.Concat(token.AsSpan(0, head), "…", token.AsSpan(token.Length - tail));
    }
}
