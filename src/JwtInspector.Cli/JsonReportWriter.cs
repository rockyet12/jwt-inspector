using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using JwtInspector.Domain;

namespace JwtInspector.Cli;

/// <summary>
/// Serializa un <see cref="InspectionReport"/> como JSON machine-readable
/// (opción <c>--json</c>). El contrato es estable para scripts:
/// <code>
/// {
///   "header":       { ...claims crudos del header... },
///   "payload":      { ...claims crudos del payload... },
///   "verification": { "status": "Valid", "algorithm": "HS256", "message": null },
///   "findings":     [ { "code": "...", "severity": "Warning", "message": "..." } ]
/// }
/// </code>
/// </summary>
internal static class JsonReportWriter
{
    /// <summary>
    /// Opciones compartidas: JSON indentado y sin escapes innecesarios, para
    /// que los mensajes en español se lean con acentos en la terminal.
    /// </summary>
    public static readonly JsonSerializerOptions Options = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    /// <summary>Escribe el informe JSON completo en <paramref name="output"/>.</summary>
    public static void Write(InspectionReport report, TextWriter output)
    {
        using var buffer = new MemoryStream();

        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
        }))
        {
            writer.WriteStartObject();

            writer.WritePropertyName("header");
            report.Token.Header.Raw.WriteTo(writer);

            writer.WritePropertyName("payload");
            report.Token.Payload.Raw.WriteTo(writer);

            writer.WritePropertyName("verification");
            writer.WriteStartObject();
            writer.WriteString("status", report.Verification.Status.ToString());
            writer.WriteString("algorithm", report.Verification.Algorithm);
            if (report.Verification.Message is null)
            {
                writer.WriteNull("message");
            }
            else
            {
                writer.WriteString("message", report.Verification.Message);
            }

            writer.WriteEndObject();

            writer.WritePropertyName("findings");
            writer.WriteStartArray();
            foreach (var finding in report.Findings)
            {
                writer.WriteStartObject();
                writer.WriteString("code", finding.Code);
                writer.WriteString("severity", finding.Severity.ToString());
                writer.WriteString("message", finding.Message);
                writer.WriteEndObject();
            }

            writer.WriteEndArray();

            writer.WriteEndObject();
        }

        output.WriteLine(Encoding.UTF8.GetString(buffer.ToArray()));
    }
}
