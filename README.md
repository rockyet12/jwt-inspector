# jwt-inspector

CLI en **.NET 10** para inspeccionar tokens **JWT** desde la terminal: decodifica header y payload, analiza los claims, verifica la firma **HMAC** y explica los riesgos de seguridad en español.

Es el complemento natural de [solid-auth](https://github.com/rockyet12/solid-auth): allí se emiten los tokens, acá se auditan.

```bash
$ jwt-inspector "$TOKEN" --secret "$JWT_SECRET"
jwt-inspector · 3 segmentos · firma presente

Header
  alg  HS256
  typ  JWT

Payload
  sub    demo
  email  demo@example.com
  role   Member
  iat    2026-12-09 00:19:36 UTC (emitido hace 32 segundos)
  exp    2026-12-09 00:35:06 UTC (válido, vence en 15 minutos)
  iss    SolidAuth
  aud    SolidAuth.Client

Firma
  Algoritmo: HS256
  Estado:    válida

Hallazgos
  ℹ [info] no_issues_detected No se detectaron problemas...

Resultado: sin problemas detectados.
```

---

## Qué detecta

### Estructura y claims

| Código | Gravedad | Qué significa |
| --- | --- | --- |
| `alg_none` | Error | El token declara `alg: none`: no está firmado y cualquiera puede modificarlo |
| `alg_missing` | Error | No declara algoritmo |
| `unsigned_token` | Error | No trae segmento de firma |
| `token_expired` | Warning | `exp` ya pasó (muestra fecha y hace cuánto) |
| `missing_exp` | Warning | No hay vencimiento: el token vive para siempre |
| `not_yet_valid` | Warning | `nbf` está en el futuro |
| `issued_in_future` | Warning | `iat` está en el futuro |
| `long_lifetime` | Warning | Vida útil mayor a 24 h |
| `exp_before_iat` | Warning | Cronología imposible: nace después de morir |
| `nbf_after_exp` | Warning | El token nunca sería válido |
| `missing_aud` / `missing_iss` | Warning | Faltan emisor o audiencia: no se puede acotar el reuso |
| `empty_aud` | Warning | `aud` presente pero vacío o mal formado |
| `unexpected_typ` | Warning | `typ` distinto de `JWT` |
| `unsupported_crit` | Warning | Cabeceras críticas que no procesamos |
| `external_key_url` | Warning | `jku`/`x5u`: URL de claves externa, riesgo de SSRF |
| `invalid_numeric_date_*` | Warning | `exp`/`iat`/`nbf` presente pero no numérico |
| `no_issues_detected` | Info | No se encontraron problemas |

### Firma

- **HS256 / HS384 / HS512**: verificación real con el secreto (`--secret`).
- Comparación en **tiempo constante** (`CryptographicOperations.FixedTimeEquals`).
- Detecta **confusión de algoritmos**: si el token declara `RS256`/`ES256`/`EdDSA` y se pasa una clave como secreto HMAC, lo marca como `UnsupportedAlgorithm` en vez de validarlo.
- Nunca usa el secreto vacío para validar (un token forjado con clave vacía no pasa).

---

## Instalación

Requisitos: **.NET SDK 10**.

```bash
git clone https://github.com/rockyet12/jwt-inspector.git
cd jwt-inspector
dotnet build -c Release
```

El build deja el ejecutable listo. Para usarlo sin instalar nada:

```bash
./src/JwtInspector.Cli/bin/Release/net10.0/jwt-inspector "$TOKEN"
```

Ese ejecutable arranca en ~0.1 s porque no recompila nada. `dotnet run` también
funciona, pero **recompila el proyecto en cada ejecución** (varios segundos), así
que conviene reservarlo para desarrollo.

### Instalarlo como comando global

El proyecto se empaqueta como `dotnet tool`, así que podés generar el paquete e instalarlo:

```bash
dotnet pack src/JwtInspector.Cli -c Release -o ./nupkg
dotnet tool install --global jwt-inspector --add-source ./nupkg

jwt-inspector --version   # jwt-inspector 1.0.0
```

Para desinstalarlo: `dotnet tool uninstall --global jwt-inspector`.

---

## Uso

```
jwt-inspector <token> [opciones]
pbpaste | jwt-inspector [opciones]
```

Si no pasás el token como argumento y **stdin no es una terminal** (pipe o archivo), se lee desde ahí.

| Opción | Efecto |
| --- | --- |
| `--secret <secreto>` | Verifica la firma HMAC con ese secreto |
| `--json` | Salida JSON machine-readable |
| `--no-color` | Desactiva colores ANSI (también si la salida está redirigida o `NO_COLOR` está seteada) |
| `--no-stdin` | No lee el token de stdin |
| `-h`, `--help` | Muestra la ayuda |
| `--version` | Muestra la versión |

### Exit codes

| Código | Significado |
| --- | --- |
| `0` | Sin errores; firma válida o no verificada |
| `1` | Hay hallazgos `Error` o la firma verificada no coincide |
| `2` | Token inválido, error de uso o no se recibió token |

Pensado para scripts y CI:

```bash
jwt-inspector "$TOKEN" --secret "$SECRET" --no-color > /dev/null || echo "token inseguro"
```

---

## Arquitectura

```
src/
├── JwtInspector.Domain      # Parser Base64Url+JSON, modelo del token, hallazgos y puertos
├── JwtInspector.Analysis    # ClaimAnalyzer: reglas sobre claims y fechas
├── JwtInspector.Security    # HmacSignatureVerifier: verificación de firma
└── JwtInspector.Cli         # Parsing de args, render humano y JSON, exit codes
tests/
├── JwtInspector.Analysis.Tests   # 24 tests
├── JwtInspector.Security.Tests   # 31 tests
└── JwtInspector.Cli.Tests        # 13 tests
```

La dirección de dependencias es hacia adentro: `Cli → Analysis/Security → Domain`. El dominio no conoce la terminal ni la criptografía concreta; define los puertos `ITokenAnalyzer` e `ISignatureVerifier` que las otras capas implementan.

### SOLID aplicado

- **SRP**: el parser no valida firma; el analizador no verifica criptografía; el writer no decide exit codes.
- **OCP**: nuevas reglas de análisis se agregan en `ClaimAnalyzer` sin tocar el CLI ni el parser.
- **LSP**: `ClaimAnalyzer` y `HmacSignatureVerifier` son intercambiables por dobles en los tests porque respetan sus puertos.
- **ISP**: `ITokenAnalyzer` e `ISignatureVerifier` son interfaces mínimas y separadas.
- **DIP**: el CLI depende de las abstracciones del dominio, no de implementaciones concretas más que en su composition root.

---

## Tests

```bash
dotnet test
```

**84 tests** en total: parser (estructura, Base64Url y JSON), análisis de claims, verificación de firma (incluye manipulación de payload, `alg: none` y confusión de algoritmos) y comportamiento del CLI (opciones, JSON, stdin y exit codes).

---

## Seguridad

Esta herramienta es **de inspección local**. No envía el token ni el secreto a ningún lado, no hace red y no escribe archivos.

Tené en cuenta:

- Decodificar un JWT **no** es validarlo: cualquiera puede leer el payload.
- Un token con firma válida sigue pudiendo estar vencido o tener claims incorrectos.
- No pegues tokens de producción reales en terminales compartidas ni en historiales de shell: quedan registrados. Usá una variable de entorno o `read -s`.
