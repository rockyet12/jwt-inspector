namespace JwtInspector.Cli;

/// <summary>
/// Opciones de línea de comandos ya interpretadas.
///
/// El parseo es manual a propósito: el CLI no arrastra dependencias externas
/// (ni siquiera System.CommandLine). <see cref="Error"/> conserva el mensaje
/// del primer problema encontrado para que la aplicación lo muestre y salga
/// con código 2.
/// </summary>
internal sealed record CliOptions
{
    /// <summary>Token JWT recibido como argumento posicional, si lo hubo.</summary>
    public string? Token { get; init; }

    /// <summary>Secreto HMAC para verificar la firma (<c>--secret</c>).</summary>
    public string? Secret { get; init; }

    /// <summary>Emitir la salida como JSON (<c>--json</c>).</summary>
    public bool Json { get; init; }

    /// <summary>Desactivar los códigos ANSI (<c>--no-color</c>).</summary>
    public bool NoColor { get; init; }

    /// <summary>No leer el token de la entrada estándar (<c>--no-stdin</c>).</summary>
    public bool NoStdin { get; init; }

    /// <summary>Mostrar la ayuda y salir con código 0 (<c>-h</c> / <c>--help</c>).</summary>
    public bool ShowHelp { get; init; }

    /// <summary>Mostrar la versión y salir con código 0 (<c>--version</c>).</summary>
    public bool ShowVersion { get; init; }

    /// <summary>Error de uso detectado durante el parseo, o null si todo está bien.</summary>
    public string? Error { get; init; }

    /// <summary>
    /// Interpreta los argumentos del proceso.
    ///
    /// Gramática soportada: <c>jwt-inspector &lt;token&gt; [opciones]</c>, donde
    /// <c>&lt;token&gt;</c> es opcional si hay datos en stdin. Se acepta un único
    /// token posicional; <c>--</c> fuerza a tratar el resto como posicionales.
    /// </summary>
    public static CliOptions Parse(IReadOnlyList<string> args)
    {
        string? token = null;
        string? secret = null;
        string? error = null;
        var json = false;
        var noColor = false;
        var noStdin = false;
        var showHelp = false;
        var showVersion = false;
        var positionalOnly = false;

        for (var index = 0; index < args.Count; index++)
        {
            var argument = args[index];

            if (positionalOnly)
            {
                AssignToken(argument, ref token, ref error);
                continue;
            }

            switch (argument)
            {
                case "--":
                    positionalOnly = true;
                    break;

                case "-h" or "--help":
                    showHelp = true;
                    break;

                case "--version":
                    showVersion = true;
                    break;

                case "--json":
                    json = true;
                    break;

                case "--no-color":
                    noColor = true;
                    break;

                case "--no-stdin":
                    noStdin = true;
                    break;

                case "--secret":
                    if (index + 1 >= args.Count)
                    {
                        error ??= "La opción --secret necesita un valor.";
                    }
                    else if (string.IsNullOrEmpty(args[index + 1]))
                    {
                        error ??= "La opción --secret necesita un valor no vacío.";
                        index++;
                    }
                    else
                    {
                        secret = args[++index];
                    }

                    break;

                default:
                    if (argument.StartsWith("--secret=", StringComparison.Ordinal))
                    {
                        var value = argument["--secret=".Length..];
                        if (value.Length == 0)
                        {
                            error ??= "La opción --secret necesita un valor no vacío.";
                        }
                        else
                        {
                            secret = value;
                        }
                    }
                    else if (argument.Length > 1 && argument[0] == '-')
                    {
                        error ??= $"Opción desconocida: {argument}.";
                    }
                    else
                    {
                        AssignToken(argument, ref token, ref error);
                    }

                    break;
            }
        }

        return new CliOptions
        {
            Token = string.IsNullOrWhiteSpace(token) ? null : token.Trim(),
            Secret = secret,
            Json = json,
            NoColor = noColor,
            NoStdin = noStdin,
            ShowHelp = showHelp,
            ShowVersion = showVersion,
            Error = error
        };
    }

    /// <summary>
    /// Guarda el token posicional; un segundo token es un error de uso porque
    /// el CLI solo inspecciona uno por ejecución.
    /// </summary>
    private static void AssignToken(string argument, ref string? token, ref string? error)
    {
        if (token is not null)
        {
            error ??= "Se recibió más de un token: se inspecciona uno por ejecución.";
            return;
        }

        token = argument;
    }
}
