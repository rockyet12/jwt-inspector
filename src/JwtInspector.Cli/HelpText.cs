using System.Reflection;

namespace JwtInspector.Cli;

/// <summary>
/// Textos de ayuda y versión. Se mantienen separados del flujo para poder
/// testear la salida sin ejecutar el proceso.
/// </summary>
internal static class HelpText
{
    /// <summary>Nombre del ejecutable tal como lo ve el usuario.</summary>
    public const string ProgramName = "jwt-inspector";

    /// <summary>
    /// Ayuda completa: uso, opciones, códigos de salida y ejemplos.
    /// </summary>
    public const string Usage = """
        jwt-inspector — inspecciona tokens JWT sin salir de la terminal.

        Uso:
          jwt-inspector <token> [opciones]
          pbpaste | jwt-inspector [opciones]

        Si no pasás el token como argumento y la entrada estándar no es una
        terminal (pipe o archivo), se lee el token desde stdin.

        Opciones:
          --secret <secreto>  Verifica la firma HMAC del token con ese secreto.
          --json              Emite la salida como JSON machine-readable.
          --no-color          Desactiva los colores ANSI aunque sea una terminal.
          --no-stdin          No intenta leer el token desde la entrada estándar.
          -h, --help          Muestra esta ayuda.
          --version           Muestra la versión del programa.

        Códigos de salida:
          0  El token se inspeccionó sin hallazgos de gravedad Error y, si se
             verificó, la firma es válida.
          1  Hay al menos un hallazgo Error o la firma verificada es inválida.
          2  El token es inválido (no se pudo parsear) o hubo un error de uso.

        Ejemplos:
          jwt-inspector eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
          jwt-inspector "$(pbpaste)" --secret mi-secreto
          cat token.txt | jwt-inspector --json | jq .findings
        """;

    /// <summary>Línea de versión, tomada del assembly en tiempo de ejecución.</summary>
    public static string VersionLine()
    {
        var informational = typeof(HelpText).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;

        if (string.IsNullOrWhiteSpace(informational))
        {
            return ProgramName;
        }

        // Las compilaciones con SourceLink añaden "+<commit>"; no aporta al usuario.
        var separator = informational.IndexOf('+', StringComparison.Ordinal);
        var version = separator > 0 ? informational[..separator] : informational;

        return $"{ProgramName} {version}";
    }
}
