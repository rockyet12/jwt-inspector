namespace JwtInspector.Cli;

/// <summary>Colores disponibles en la paleta, independientes del código ANSI.</summary>
internal enum AnsiColor
{
    Red,
    Green,
    Yellow,
    Cyan,
    Dim,
    Bold
}

/// <summary>
/// Colores ANSI del CLI. La paleta se construye en modo "apagado" cuando la
/// salida está redirigida o el usuario pasó <c>--no-color</c>, y en ese caso
/// todos los métodos devuelven el texto intacto (sin secuencias de escape).
/// </summary>
internal sealed class AnsiPalette
{
    private const string ResetCode = "\u001b[0m";

    private readonly bool _enabled;

    private AnsiPalette(bool enabled) => _enabled = enabled;

    /// <summary>Paleta sin colores: ideal para pipes, archivos y tests.</summary>
    public static AnsiPalette Plain { get; } = new(false);

    /// <summary>Paleta con secuencias ANSI para terminales interactivas.</summary>
    public static AnsiPalette Color { get; } = new(true);

    public string Red(string text) => Paint(AnsiColor.Red, text);

    public string Green(string text) => Paint(AnsiColor.Green, text);

    public string Yellow(string text) => Paint(AnsiColor.Yellow, text);

    public string Cyan(string text) => Paint(AnsiColor.Cyan, text);

    public string Dim(string text) => Paint(AnsiColor.Dim, text);

    public string Bold(string text) => Paint(AnsiColor.Bold, text);

    /// <summary>
    /// Aplica un color elegido en tiempo de ejecución (por ejemplo desde un
    /// switch por severidad). Existe porque los method groups no tienen tipo
    /// natural dentro de una tupla.
    /// </summary>
    public string Paint(AnsiColor color, string text) =>
        _enabled ? string.Concat(Code(color), text, ResetCode) : text;

    private static string Code(AnsiColor color) => color switch
    {
        AnsiColor.Red => "\u001b[31m",
        AnsiColor.Green => "\u001b[32m",
        AnsiColor.Yellow => "\u001b[33m",
        AnsiColor.Cyan => "\u001b[36m",
        AnsiColor.Dim => "\u001b[2m",
        _ => "\u001b[1m"
    };
}
