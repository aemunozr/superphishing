# Security Analysis Pipeline

Proyecto autocontenido de Kiro para procesar e investigar evidencias de seguridad. El diseño prioriza **procesamiento determinístico** y reserva la IA para interpretación, correlación y decisiones que lo requieran.

## Abrir el proyecto

1. Descomprime el ZIP.
2. En Kiro, abre la carpeta `security-analysis-pipeline` con **File → Open Folder**.
3. Selecciona el agente `security-analyst`.
4. Importa una sola vez los cinco Powers locales desde `powers/*` siguiendo `docs/KIRO-SETUP.md`.

No se instalan herramientas de análisis, binarios ni servidores nuevos. Solo se registran los cinco paquetes Power locales en Kiro; las conexiones apuntan a los servidores MCP existentes de tu laboratorio.

## Arquitectura

```mermaid
flowchart LR
    subgraph M365["Microsoft 365"]
        MB[("Buzón phishing@<br/>reportes de usuarios")]
        GR[Microsoft Graph API<br/>Mail.Read, solo lectura]
        MB --- GR
    end

    subgraph WS["Estación Windows del analista · Kiro · cmd, sin PowerShell · C:\Kiro Projects\superphishing"]
        subgraph ING["Ingesta (motor Python, sin IA) · .venv\Scripts\python"]
            GI[engine/graph_import.py<br/>sondeo incremental del buzón]
            RV[engine/revision.py<br/>manual por fechas] --> GI
            GI --> IN[engine/ingest_msg.py<br/>MSG → EML + extracción]
            IN --> SS[engine/static_scan.py<br/>escaneo estático local]
            GI --> ST[("storage/graph_inbox/<br/>MSG descargados")]
            ENV[".env local<br/>GRAPH_* · REMNUX_STAGE_* · WEBDAV_*<br/>ignorado por git"] -.-> GI
            VENV[.venv · extract-msg] -.-> IN
        end

        subgraph STO["Almacenamiento único (compartido por ingesta y análisis)"]
            CS[("cases/<br/>expedientes<br/>state.json · findings.json ·<br/>final-report.md")]
            DB[("storage/cases.db<br/>índice, checkpoint,<br/>contenedores, caché VT")]
        end

        subgraph AGT["Análisis (Kiro)"]
            STR[Steering<br/>security-analysis · mcp-status]
            HK[Hook READY<br/>analizar-expediente-nuevo]
            AG["Agente security-analyst<br/>shell denegado,<br/>escribe solo analysis y report"]
            SK[Skills workspace<br/>triage · email · url ·<br/>mcp-discovery · reporting]
            PW[Powers<br/>threat-intelligence · static-analysis ·<br/>reverse-engineering · dynamic-analysis ·<br/>exposure-hunting]
            STR -.->|reglas siempre cargadas| AG
            HK -->|caso nuevo no finalizado| AG
            AG --> SK
            AG --> PW
        end

        SS --> CS
        IN --> CS
        IN --> DB
        CS -->|READY| HK
        AG -->|lee artefactos,<br/>escribe solo análisis| CS
    end

    subgraph MCP["Servidores MCP"]
        DN[Darknet · Docker<br/>OTX, GreyNoise, CIRCL, Tor<br/>abuse.ch y PhishTank sin acceso]
        GT[GTI agentic<br/>escalados y campañas]
        RM[REMnux + REMnux Docs<br/>análisis estático y<br/>probe de redirecciones]
        RE[Ghidra · Radare2]
        XD[x64dbg<br/>laboratorio Windows aislado]
        FL[CrowdStrike Falcon<br/>solo lectura]
        CSA[Cisco Secure Access<br/>sin herramientas hoy]
    end

    GI -->|OAuth2 client credentials<br/>HTTPS| GR
    SS -.->|"remnux_stage.py · adjuntos de riesgo<br/>WebDAV, scp o carpeta montada"| RM
    PW -->|threat-intelligence| DN
    PW -->|threat-intelligence| GT
    PW -->|static-analysis| RM
    PW -->|reverse-engineering| RE
    PW -.->|dynamic-analysis<br/>con autorización| XD
    PW -->|exposure-hunting| FL
    PW -.->|exposure-hunting| CSA
```

| Componente | Dónde corre | Responsabilidad | Escribe en |
|---|---|---|---|
| `graph_import.py` | Estación Windows, vía Programador de tareas (`deploy\windows\ingesta.cmd`) | Sondeo incremental del buzón; solo descarga adjuntos `.msg`. Una pasada a la vez (`storage/ingest.lock`) | `storage/` |
| `revision.py` | Estación Windows | Revisión manual por rango de fechas; comparte el bloqueo de ingesta | `storage/` |
| `ingest_msg.py` | Estación Windows | MSG → EML, extracción, hashes, deduplicación | `cases/`, `storage/cases.db` |
| `case_report.py` | Estación Windows | Resumen de expedientes por ruta: total, veredictos y tabla de correos (solo lectura) | Archivo indicado en `--output` |
| `case_index.py` | Estación | Índice y agrupación compacta de casos, lotes de análisis y casos con etapas `failed` (solo lectura) | Archivo indicado en `--output` |
| `case_set.py` | Estación | Edición segura de veredicto y campañas, cierre de etapas con la hora real y validación de `state.json`/`findings.json` | `analysis/` de los casos (solo con `--aplicar`); `report/` solo en veredicto y campañas |
| `campaign_match.py` | Estación | Sugiere la campaña de casos sin campaña a partir de sus indicadores (solo lectura) | Archivo indicado en `--output` |
| `ioc_export.py` | Estación | Lista consolidada de IOC para bloqueo, con reglas de plataformas compartidas (solo lectura) | Archivo indicado en `--output` |
| Agente `security-analyst` | Kiro (estación) | Triage, correlación, veredicto, informe | `analysis/` y `report/` del caso |
| Powers / MCP | Servidores remotos | Reputación, análisis estático, reversing, dinámica | Ninguno en el proyecto |

La ingesta y el análisis corren en la misma estación Windows y comparten el mismo `cases/` y el mismo `storage/cases.db`. No hay copia de expedientes entre máquinas: el hook `READY` detecta el caso recién creado y lo entrega al agente. Solo los servidores MCP (REMnux, Darknet, GTI, Ghidra, Radare2, x64dbg, Falcon) son remotos.

El despliegue como servicio systemd en Ubuntu (`deploy/ubuntu/`) sigue en el repositorio como alternativa, pero no es el modo de operación actual. Si se reactivara, ingesta y análisis volverían a tener `cases/` y `cases.db` separados.

## Flujo

```mermaid
flowchart TD
    subgraph Ingesta["Ingesta (Python, sin IA)"]
        A[Buzón de reportes<br/>Microsoft Graph] -->|ejecución en la estación<br/>graph_import.py| C
        A -->|por fechas<br/>revision.py| C
        B[MSG local o carpeta READY<br/>ingest_msg.py / import_messages.py] --> D
        C[Correo contenedor<br/>solo metadatos del reporte] -->|adjunto .msg<br/>validación OLE| D
        D{¿SHA-256 ya<br/>registrado?} -->|sí| X[duplicate<br/>no se crea caso]
        D -->|no| E[MSG → EML<br/>extract-msg]
        E --> F[Extracción<br/>headers, body, URLs,<br/>IPs, dominios, adjuntos]
        F -->|hay adjuntos| SS["Escaneo estático local<br/>static_scan.py · PDF, SVG/HTML<br/>extracted/static_scan.json"]
        F --> G[(Expediente cases/CASE-...<br/>+ índice SQLite)]
        SS -->|escalate_to_remnux| RS["Envío a REMnux antes de READY<br/>remnux_stage.py · webdav, copy o scp<br/>SHA-256 verificado"]
        SS --> G
        RS --> G
        G -.->|paso aparte, CLI<br/>reputation.py, solo GET| RP[Reputación VirusTotal con caché<br/>extracted/reputation.json]
    end

    subgraph Analisis["Análisis (agente security-analyst)"]
        G --> H[Triage<br/>case.json, summary.json, state.json]
        H --> CP{"¿Misma campaña que<br/>un caso cerrado?<br/>remitente · Message-ID ·<br/>patrón de URL"}
        CP -->|sí, duplicado de plantilla| AB["Cierre abreviado<br/>solo diferencias +<br/>referencia al caso principal"]
        CP -->|no| I[email-analysis<br/>SPF/DKIM/DMARC, Received]
        CP -->|hay URLs| J["url-analysis<br/>sintáctico + probe REMnux<br/>solo phishing o suspicious"]
        CP -->|IOCs relevantes| K["threat-intelligence<br/>reputation.json → Darknet → GTI<br/>omite fuentes de mcp-status"]
        CP -->|adjuntos marcados<br/>como riesgo en static_scan| L["static-analysis<br/>REMnux sobre mcp_path<br/>de remnux_stage.json"]
        J -->|salto descargable| L
        K -->|veredicto phishing/fraud/malware<br/>e IOC de red confirmados| O[exposure-hunting<br/>CrowdStrike Falcon, solo lectura,<br/>una vez por campaña]
        L -->|binario PE/ELF| M[reverse-engineering<br/>Ghidra, Radare2]
        L -.->|solo con autorización<br/>y laboratorio aislado| N[dynamic-analysis<br/>x64dbg]
    end

    I --> R
    J --> R
    K --> R
    L --> R
    M --> R
    N -.-> R
    O --> R
    AB --> R
    R[evidence-reporting<br/>state.json, findings.json,<br/>report/final-report.md]
```

Las ramas que el triage no justifica quedan como `not_applicable` u omitidas con motivo en `state.json`. El agente reutiliza etapas completadas cuando el fingerprint de su entrada no cambió.

Las URLs nunca se abren desde la estación ni la red corporativa. La única excepción es el probe de `url-analysis`: se ejecuta en REMnux, solo en casos `phishing` o `suspicious`, sin datos de la víctima, sin JavaScript y sin eludir anti-bot ni login. En campañas con enlaces únicos se siguen hasta 3 enlaces representativos, no uno por caso.

## Diseño de bajo consumo

- Python realiza conversión, parsing, extracción, normalización, hashes y deduplicación sin LLM.
- El agente empieza por `case.json`, `summary.json` y `analysis/state.json`; abre artefactos completos solo cuando una pregunta concreta lo requiere.
- Cinco Skills generales de workspace: triage, email, URL, descubrimiento selectivo MCP e informes.
- Cinco Powers especializados: CTI, análisis estático, ingeniería inversa, dinámica y exposición.
- Un único agente de análisis, `security-analyst`. En lotes, el coordinador delega en él como sub-agente (nunca en un agente genérico sin restricciones): hasta 15 casos simples o 6 con phishing o adjuntos por lote, con un prompt corto porque las reglas ya están en el steering.
- Agrupación por campaña antes de analizar: un caso a fondo por grupo y cierre abreviado en los duplicados de plantilla.
- `.kiro/steering/mcp-status.md` lista las fuentes MCP que hoy fallan, para que el agente no gaste llamadas en ellas.
- Cada Power contiene solo los MCP de su especialidad. Kiro administra y activa/desactiva esas conexiones junto al Power.
- El agente usa `includeMcpJson: false` y `includePowers: true`: no importa el inventario MCP global al contexto.
- Las Skills usan carga progresiva: metadatos al inicio y contenido completo bajo demanda.
- Los secretos se suministran mediante variables de entorno aprobadas; no están en el repositorio.
- JSON por expediente para estado/hallazgos; SQLite para índice y deduplicación determinística.
- Shell denegado al agente. Solo puede actualizar estado, hallazgos e informe del caso activo, y debe leerlos antes de editarlos.
- En la estación Windows no hay PowerShell. `cmd` se usa solo para el motor, los tests y git de solo lectura.

## Steering y hook

| Archivo | Función |
|---|---|
| `.kiro/steering/security-analysis.md` | Reglas globales, vocabulario fijo de veredictos y severidades, excepción de URLs para REMnux, reglas de lotes |
| `.kiro/steering/mcp-status.md` | Fuentes MCP que no se deben consultar y fuentes operativas; actualízalo cuando cambie |
| `.kiro/hooks/analizar-expediente-nuevo.json` | Al aparecer un `READY`, delega el caso en `security-analyst` si no está finalizado |

## Skills generales

| Skill | Función |
|---|---|
| `triage` | Decide qué ramas aplicar y en qué orden |
| `email-analysis` | Headers, autenticación, MIME y señales de ingeniería social |
| `url-analysis` | Sintaxis, dominios, redirecciones observadas y reputación autorizada |
| `mcp-tool-discovery` | Descubrimiento selectivo de herramientas del Power activo |
| `evidence-reporting` | Tracking de etapas, hallazgos y construcción del informe |

## Powers y servidores MCP

| Power | Servidores | Skill especializada |
|---|---|---|
| `threat-intelligence` | Darknet + GTI agentic | `ioc-correlation` |
| `static-analysis` | REMnux + REMnux Docs (también ejecuta el probe de redirecciones) | `file-analysis` |
| `reverse-engineering` | Ghidra + Radare2 | `reverse-engineering` |
| `dynamic-analysis` | x64dbg | `dynamic-analysis` |
| `exposure-hunting` | CrowdStrike Falcon, Cisco Secure Access (solo lectura; Cisco sin herramientas hoy) | `exposure-assessment` |

Procmon no aparece en la configuración MCP compartida, por lo que no se anuncia como conectado.

## Configurar Kiro

Sigue `docs/KIRO-SETUP.md` y `docs/MCP-ENVIRONMENT.md`. Las credenciales que se compartieron en la conversación deben rotarse antes del primer uso. Ningún secreto está incluido en este ZIP.

Cada Power trae `mcp.json.example`, versionado y con placeholders `${VARIABLE}` en todas las cabeceras de autenticación. El `mcp.json` real de cada Power es local, lleva tus credenciales y está en `.gitignore`. Lo mismo vale para `.kiro/settings/mcp.json`, que solo debe desactivar (`"disabled": true`) los seis servidores globales homónimos: `remnux`, `remnux-docs`, `ghidra`, `radare2`, `darknet` y `x64dbg`.

## Preparar un caso desde MSG

### Carpeta creada por el colector

```bash
.venv/bin/python engine/import_messages.py /ruta/a/descargas --recursive --ready-only
```

El motor valida los SHA-256 declarados. Si MSG y EML coinciden con `metadata.json`, reutiliza el EML y evita convertir de nuevo.

### MSG individual

```bash
.venv/bin/python engine/ingest_msg.py /ruta/al/correo.msg
```

Todo el motor se ejecuta dentro del venv del proyecto (`extract-msg` es necesario para convertir un MSG sin EML verificado):

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python engine/ingest_msg.py /ruta/al/correo.msg
```

### Buzón de reportes vía Microsoft Graph

`engine/graph_import.py` sondea el buzón y crea un expediente por cada adjunto `.msg` (el correo contenedor solo aporta metadatos del reporte). Es incremental: guarda un checkpoint en `storage/cases.db`, omite contenedores ya procesados y reintenta hasta 3 veces los que fallan.

Los cortes de red sin respuesta HTTP (reset de conexión como `WinError 10054`, errores de TLS, timeouts) se reintentan 3 veces por petición, con esperas de 2, 4 y 8 s. Si persisten, el correo queda en `retry` y la pasada sigue con el resto. Si falla la propia paginación del buzón, el resumen se imprime igual con la clave `aborted`, el checkpoint no avanza y el comando termina con código 1; relanzarlo retoma lo que falte.

Las credenciales `GRAPH_*` se toman del entorno o, con `--env-file`, de un archivo `KEY=VALUE` (por ejemplo el `.env` local, ignorado por git). Del archivo solo se cargan variables `GRAPH_*`, `REMNUX_STAGE_*` y `WEBDAV_*` (estas dos para enviar adjuntos de riesgo a REMnux durante la ingesta). Nunca pisan las ya definidas en el entorno y no se imprimen sus valores. `revision.py` admite la misma opción.

```bash
# macOS / Ubuntu
.venv/bin/python engine/graph_import.py --env-file .env      # una pasada
```

```bat
:: Windows (cmd)
.venv\Scripts\python engine\graph_import.py --env-file .env
.venv\Scripts\python engine\graph_import.py --env-file .env --resumen storage\logs\graph-import-ultima.json
```

Con `--resumen ARCHIVO`, el resumen JSON completo se escribe en ese archivo (UTF-8) y la consola solo muestra los conteos (`imported=3, duplicate=1`). `revision.py` admite la misma opción.

**Una sola ingesta a la vez.** `graph_import.py` y `revision.py` toman un bloqueo exclusivo sobre `storage/ingest.lock` antes de empezar. Si hay otra pasada en curso, terminan con código 3 y un mensaje con el PID y la hora de inicio de la otra, sin tocar casos ni la base. Es un bloqueo del sistema operativo: si el proceso muere, se libera solo, y el archivo que queda en disco no bloquea nada. `revision.py --listar` no lo necesita, porque no crea casos. Además, el renombrado final del expediente (`.CASE-....part` → `CASE-...`) se reintenta 5 veces si el antivirus o el indexador lo bloquean un instante (`WinError 5`).

#### Programador de tareas de Windows (modo actual)

La ingesta periódica se lanza con `deploy\windows\ingesta.cmd`, que ejecuta una pasada desde la raíz del proyecto con el venv y el `.env` local. Deja el resumen de la última pasada en `storage\logs\graph-import-ultima.json` y acumula avisos, errores y el código de salida en `storage\logs\graph-import.log`. No conviene lanzar la ingesta desde el chat de Kiro: la herramienta de shell puede dar por terminado el comando mientras sigue corriendo, y antes del bloqueo eso provocaba pasadas simultáneas.

Para crear la tarea cada 5 minutos con el usuario actual (ejecutar una vez en `cmd`; ajusta la ruta si el proyecto está en otro lugar):

```bat
schtasks /Create /TN "superphishing\ingesta" /SC MINUTE /MO 5 /TR "\"C:\Kiro Projects\superphishing\deploy\windows\ingesta.cmd\"" /F
schtasks /Run /TN "superphishing\ingesta"          :: prueba manual
schtasks /Query /TN "superphishing\ingesta" /V /FO LIST
schtasks /Change /TN "superphishing\ingesta" /DISABLE   :: pausar
```

La tarea solo corre con la sesión del usuario iniciada. Para que corra sin sesión hace falta `/RU` con una cuenta y contraseña, o una cuenta de servicio, según la política del equipo. Si una pasada dura más de 5 minutos, la siguiente sale con código 3 y no hace nada.

Alternativa (no es el modo actual): en Ubuntu se puede instalar como timer de systemd en `/opt/superphishing`:

```bash
sudo ./deploy/ubuntu/install.sh
sudoedit /etc/superphishing/graph.env             # credenciales GRAPH_*
sudo systemctl start superphishing-graph.service   # prueba manual
journalctl -u superphishing-graph.service -n 50
sudo systemctl enable --now superphishing-graph.timer
```

#### Reputación VirusTotal (determinística, con caché)

`engine/reputation.py` consulta la API v3 de VirusTotal **solo con GET** (nunca sube archivos ni pide escaneos) para los IOC de contexto del expediente: hashes de adjuntos que no son imágenes, el dominio del remitente y las URLs clicables, hasta 5 por caso. Excluye la infraestructura propia, los proveedores de correo y las plataformas masivas, y nunca envía direcciones de correo. Cada IOC se guarda en caché en `storage/cases.db` (7 días si se encontró, 1 día si no), y deja un resumen en `extracted/reputation.json` que el triage lee sin gastar tokens en la consulta. Si la API devuelve 429, los IOC restantes quedan `pending` para la siguiente pasada.

```bash
.venv/bin/python engine/reputation.py --env-file .env cases/CASE-...        # uno o varios casos
.venv/bin/python engine/reputation.py --offline cases/CASE-...              # solo caché
```

El MCP `gti-agentic` (agente conversacional de Google Threat Intelligence) queda reservado para escalados de severidad alta o campañas: se le pasa solo el IOC mínimo y nunca contenido ni datos personales.

#### Envío de adjuntos de riesgo a REMnux

Las herramientas MCP de REMnux solo ven archivos de su propio host; no pueden leer la estación ni el servidor de ingesta. Por eso la ingesta, después de `static_scan.py` y antes de escribir `READY`, envía allí los adjuntos de `escalate_to_remnux` con `engine/remnux_stage.py` y deja `extracted/remnux_stage.json` con la ruta que usa el agente (`mcp_path`). Las muestras se guardan como `<sha256>.bin`, sin extensión ejecutable, y nunca se abren ni se ejecutan.

`static_scan.py` escala los PDF y SVG/HTML con contenido activo y los tipos sin escáner local que pueden ejecutar código (ejecutables, scripts, Office, contenedores, LNK, ISO). Las imágenes y los documentos limpios no se envían.

Los correos y páginas MHT adjuntos (`.eml`, `.mht`, `.mhtml`, o un archivo que empieza con cabeceras RFC 822) se tratan como formato `mime_message`:

- La ingesta decodifica sus partes de texto y HTML, sin renderizarlas, y suma sus enlaces a `extracted/urls.json` con el origen `attachment:<nombre>:...`. Así la etapa `url_analysis` queda `pending` y el agente no tiene que decodificar la URL a mano.
- La fila del adjunto en `attachments.json` lleva un resumen `embedded_message` (partes, adjuntos internos, número de URLs).
- `static_scan.py` escanea el HTML interno como marcado. Un formulario, un script, una redirección o un adjunto interno de tipo activo dan riesgo `high` y se escalan a REMnux. Si solo hay enlaces, el riesgo es `review` y queda para `url-analysis`.
- Los expedientes creados antes de este cambio no se reprocesan solos. `static_scan.py` sí puede volver a escanearlos, pero su `urls.json` no cambia.

Hay tres modos de envío:

| Modo | Cómo envía | Dónde queda la muestra | Verificación del SHA-256 |
|---|---|---|---|
| `webdav` | `PUT` por HTTPS con autenticación Basic, sin seguir redirecciones | `<muestras>/<SUBDIR>/<CASE_ID>/<sha256>.bin`; con `WEBDAV_FLAT=true`, `<muestras>/<CASE_ID>__<sha256>.bin` | Descarga con `GET` y compara. Con `WEBDAV_FLAT=true` el servidor solo admite `PUT`, así que queda `hash_verified: false` y el agente lo comprueba en REMnux antes de analizar |
| `copy` | Copia a una carpeta local, montada o UNC | `<muestras>/<SUBDIR>/<CASE_ID>/<sha256>.bin` | Relee el archivo en destino |
| `scp` | OpenSSH con `StrictHostKeyChecking=yes` | `<muestras>/<SUBDIR>/<CASE_ID>/<sha256>.bin` | `sha256sum` remoto |

| Variable | Uso |
|---|---|
| `REMNUX_STAGE_MODE` | `off`, `copy`, `scp` o `webdav`. Si no está definida y existe `WEBDAV_BASE_URL`, se usa `webdav`; si no, `off` |
| `REMNUX_STAGE_SUBDIR`, `REMNUX_STAGE_SAMPLES_DIR` | Por defecto `cases` y `/opt/samples` (directorio de muestras dentro de REMnux) |
| `WEBDAV_BASE_URL` | `webdav`: URL `https` que corresponde al directorio de muestras. Sin credenciales, query ni comillas |
| `WEBDAV_USERNAME`, `WEBDAV_PASSWORD` | `webdav`: se definen juntas. Solo en `.env`, nunca en el código |
| `WEBDAV_FLAT` | `webdav`: `true` si el servidor solo acepta `PUT` (sin `MKCOL` ni `GET`) |
| `WEBDAV_TIMEOUT`, `WEBDAV_VERIFY_SSL` | Opcionales: 300 s y `true` |
| `REMNUX_STAGE_DIR` | `copy`: carpeta local, montada o UNC que es `<muestras REMnux>/<SUBDIR>` |
| `REMNUX_STAGE_SSH_TARGET`, `REMNUX_STAGE_REMOTE_DIR` | `scp`: `usuario@host` y ruta del host que es `<muestras REMnux>/<SUBDIR>` (bind mount del contenedor) |
| `REMNUX_STAGE_SSH_PORT`, `REMNUX_STAGE_SSH_KEY`, `REMNUX_STAGE_KNOWN_HOSTS` | `scp`, opcionales; sin contraseña interactiva |

Sin configurar, la ingesta registra `not_configured` y el agente lo deja en `pending_verifications`. Para comprobar el acceso al WebDAV y para expedientes ya creados:

```bat
:: Windows (cmd)
.venv\Scripts\python engine\remnux_stage.py --check --env-file .env
.venv\Scripts\python engine\static_scan.py cases\CASE-...
.venv\Scripts\python engine\remnux_stage.py --env-file .env cases\CASE-...
.venv\Scripts\python engine\remnux_stage.py --env-file .env --force cases\CASE-...   :: reenvía aunque conste como enviado
```

`--check` hace `PROPFIND` sobre la URL base. Con `WEBDAV_FLAT=true` sube en su lugar el archivo fijo `superphishing-check.txt`, que hay que buscar en REMnux para confirmar que el WebDAV escribe en el directorio de muestras.

En el despliegue actual, `/data_upload/` del WebDAV corresponde a `/opt/samples` en REMnux (bind mount de `/opt/mcp/samples` del anfitrión). Las tools `get_file_info` y `analyze_file` del MCP solo aceptan rutas dentro de `/home/remnux/files/samples` y rechazan `/opt/samples` con `INVALID_PATH`; para estas muestras el agente usa `run_tool` con la ruta absoluta.

#### Revisión por fechas

```bash
.venv/bin/python engine/revision.py 09-10                # el día 9 de octubre completo
.venv/bin/python engine/revision.py 09-10 15-10          # del 9 al 15 de octubre, ambos incluidos
.venv/bin/python engine/revision.py --desde 01-11        # del 1 de noviembre hasta ahora
.venv/bin/python engine/revision.py 09-10 --listar       # solo lista, no descarga ni crea casos
```

Fechas en `DD-MM`, `DD-MM-AAAA` o `AAAA-MM-DD`, en hora local del servidor (o `--tz Europe/Madrid`). No altera el checkpoint del timer, omite contenedores ya procesados (`--reprocesar` para revisarlos de nuevo) y nunca duplica expedientes, porque deduplica por SHA-256 del MSG.

El intervalo se define en `OnUnitInactiveSec` de `deploy/ubuntu/superphishing-graph.timer` (5 minutos por defecto).

El motor no abre URLs, no ejecuta adjuntos y no invoca IA. Solo usa red en la descarga desde Graph, en `reputation.py` y, si se configura, en el envío de muestras a REMnux. Conserva el MSG como evidencia primaria.

## Ejecutar análisis

Una vez creado el expediente, indica al agente:

> Analiza el expediente `CASE-...` ubicado en `cases/CASE-...`.

El agente consulta los resúmenes, ejecuta triage, activa únicamente los Powers justificados, descubre las herramientas MCP pertinentes y reutiliza etapas completadas cuando el fingerprint coincide. El análisis dinámico requiere autorización explícita por muestra y laboratorio aislado.

## Tracking

```text
cases/CASE-.../
├── original/                 # MSG original, inmutable
├── normalized/               # EML, inmutable
├── extracted/                # Headers, URLs, IPs, dominios y adjuntos
├── attachments/              # Adjuntos extraídos, inmutables
├── analysis/
│   ├── state.json            # Estados por etapa y fingerprints
│   └── findings.json         # Hallazgos breves y referencias
└── report/
    └── final-report.md       # Informe final
```

Consulta un expediente con `.venv/bin/python engine/case_cli.py CASE-...`.

### Resumen de expedientes

`engine/case_report.py` recorre una ruta y genera un resumen con el total de correos, el número por veredicto y una tabla con fecha del correo, origen, asunto y veredicto, ordenada por fecha. Toma como expediente cada carpeta con `summary.json` (de donde lee fecha, remitente y asunto) y lee el veredicto de `analysis/state.json`; si no existe, cuenta como `pending`. Es de solo lectura y no usa red.

```bat
:: Windows (cmd)
.venv\Scripts\python engine\case_report.py cases\2026\11 --output storage\resumen-noviembre.md
.venv\Scripts\python engine\case_report.py cases --desde 2026-11-01 --hasta 2026-11-30 --formato csv --output storage\noviembre.csv
```

| Opción | Uso |
|---|---|
| `ruta` | Carpeta raíz (`cases`, `cases\2026\11`) o un expediente |
| `--desde`, `--hasta` | Filtro por fecha del correo, `AAAA-MM-DD`, ambas incluidas. Los correos sin fecha válida quedan fuera |
| `--formato` | `md` (por defecto), `tsv` o `csv`. CSV y TSV se escriben en UTF-8 con BOM para Excel |
| `--sin-caso` | Omite la columna `Caso` (ID del expediente), que se incluye por defecto. `--incluir-caso` sigue aceptándose pero ya no hace falta |
| `--incluir-campana` | Añade la columna con el ID de campaña |
| `--estricto` | Devuelve código 1 si hay `state.json` o `findings.json` mal formados, o casos `phishing`, `malware` o `fraud` sin campaña |
| `--ref` | Carpeta(s) donde buscar el caso principal y el nombre de cada campaña aunque estén fuera de la ruta, p. ej. `--ref cases` (repetible) |
| `--titulo` | Título del informe Markdown |
| `--output` | Archivo de salida; sin esta opción, imprime en consola |

El caso principal de cada campaña sale de un caso de la ruta con `role: primary`. Si no hay ninguno, sale de la carpeta `--ref`, y si tampoco aparece, del `primary_case` que declaran los miembros. Sin `--ref`, una campaña abierta en otro mes muestra el principal declarado, pero puede quedar sin nombre.

```bat
.venv\Scripts\python engine\case_report.py cases\2026\12 --ref cases --incluir-campana --output storage\resumen-diciembre.md
```

Si algún expediente tiene campaña, el informe añade una sección con cada campaña, su caso principal, el número de correos y su reparto por veredicto. La campaña se lee de `analysis/findings.json`, que debe incluir este bloque:

```json
"campaign": {"id": "CMP-202611-01", "name": "...", "primary_case": "CASE-...", "role": "primary|member", "basis": "..."}
```

Los identificadores siguen el formato `CMP-AAAAMM-NN` y son estables dentro del mes. Una campaña de un solo caso tiene su propio ID, con `role: primary`. Si un valor anterior de `campaign` no seguía este formato, se conserva en `campaign_legacy`.

Filtrar por carpeta incluye correos de fecha anterior que se reportaron en ese periodo. Para filtrar por la fecha real del correo, usa `--desde` y `--hasta`.

### Reimportar expedientes borrados

La ingesta deduplica por SHA-256 del MSG usando `storage/cases.db`, así que borrar la carpeta de un expediente no basta para volver a importarlo. `case_store.py --purge-missing` lista los casos indexados cuya carpeta ya no existe; con `--apply` los elimina del índice. Después, `revision.py --reprocesar` los vuelve a descargar.

```bat
:: Windows (cmd)
.venv\Scripts\python engine\case_store.py --purge-missing            :: solo lista
.venv\Scripts\python engine\case_store.py --purge-missing --apply    :: borra esas filas del índice
.venv\Scripts\python engine\revision.py 17-11 --reprocesar --env-file .env
```

### Campañas, veredictos e IOC

Estos tres scripts evitan editar a mano los JSON de los expedientes y sacar a mano los IOC de bloqueo. Ninguno usa red ni IA.

**`case_set.py`** cambia veredicto y campañas. Por defecto solo muestra el plan; con `--aplicar` escribe de forma atómica y solo si todos los expedientes se pudieron procesar. Los casos se indican con el `CASE-ID` o un sufijo único (`66aa59ef`).

```bat
:: Cambiar el veredicto por revisión manual (deja analyst_override, analyst_review y una nota en el informe;
:: si el nuevo veredicto no es phishing/malware/fraud, retira la campaña y conserva legacy_id)
.venv\Scripts\python engine\case_set.py veredicto 6b4072fa --raiz cases --veredicto legitimate --severidad none --confianza medium --motivo "Revisión manual del analista" --aplicar

:: Asignar casos maliciosos a una campaña; el primero (o --principal) queda como caso principal
.venv\Scripts\python engine\case_set.py campana-asignar 66aa59ef --id CMP-202611-27 --nombre "Falso DocuSign vía CleverReach" --aplicar

:: Retirar la campaña, renumerar con un mapa (una sola pasada, sin encadenar) y fusionar
.venv\Scripts\python engine\case_set.py campana-quitar 47ec5491 --motivo "Agrupación benigna retirada" --aplicar
.venv\Scripts\python engine\case_set.py campana-renumerar --raiz cases\2026\10 --mapa CMP-202610-03=CMP-202610-01 --texto
.venv\Scripts\python engine\case_set.py campana-fusionar --raiz cases\2026\10 --desde CMP-202610-53 CMP-202610-55 --hacia CMP-202610-10 --principal b0baa212 --nombre "Falso aviso legal" --relacionada CMP-202611-01

:: Cerrar con la hora real las etapas que el agente dejó abiertas (primero sin --aplicar)
.venv\Scripts\python engine\case_set.py cerrar --raiz cases\2026\12
.venv\Scripts\python engine\case_set.py cerrar 8f28bd2d --completar ioc_analysis --aplicar

:: Validar vocabulario, coherencia, etapas, esquema de hallazgos y campañas (sugerencias buscadas en --ref)
.venv\Scripts\python engine\case_set.py validar --raiz cases\2026\12 --ref cases\2026 --estricto
```

`cerrar` existe porque el agente no tiene reloj ni shell. Los sub-agentes dejaban casos finalizados con etapas en `pending`, o ponían horas inventadas. El comando solo actúa sobre casos con veredicto: con un CASE-ID en `pending` da error, y en modo masivo los omite. Para cada caso:

- Cierra las etapas en `pending` o `running`. `triage` y `report` quedan `completed`, y `report` exige `report/final-report.md`. El resto queda `skipped`, con una nota que dice que no consta resultado propio. Con `--completar ETAPA` esa etapa queda `completed`.
- Usa la hora real del sistema. Sustituye las notas por defecto de la ingesta ("Pendiente ...") y conserva las del agente.
- Rellena el `completed_utc` ausente de etapas ya completadas con su `updated_utc`, y el `created_utc` ausente de los hallazgos con la última escritura del agente (`finalized_utc` o `updated_utc`). Las dos fechas son aproximadas y así lo indica la nota.
- Marca `finalized: true` y es idempotente.

`validar` comprueba además:

- Casos finalizados con etapas abiertas.
- Etapas `completed` sin `completed_utc`.
- Hallazgos sin `id`, `title`, `observation`, `interpretation` o `created_utc`, el esquema de la Skill `evidence-reporting`.
- Casos `phishing`, `malware` o `fraud` sin campaña. Si `campaign_match.py` encuentra una campaña con puntaje alto (10 o más) en `--ref`, el aviso la incluye junto con su caso principal y la evidencia.

`campana-renumerar` guarda el ID anterior en `legacy_id` y no reprocesa casos que ya lo tienen (usa `--forzar` para ignorarlo). Con `--texto` reemplaza también las menciones de IDs en `findings.json`, `state.json` e informe. Ejecútalo primero sin `--aplicar`.

**`campaign_match.py`** compara los indicadores de cada caso sin campaña con los de las campañas existentes (hash SHA-256 de adjuntos, hosts y dominios de enlaces, IPs, dominio del remitente y la forma del host, como `#.#.#.#.host.secureserver.net`) y sugiere una campaña con el puntaje y la evidencia. Los indicadores que aparecen en muchos casos o en varias campañas se ignoran por ser infraestructura común. No asigna nada: la decisión y la asignación (`case_set.py campana-asignar`) son del analista.

```bat
.venv\Scripts\python engine\campaign_match.py cases\2026\11 --ref cases\2026                  :: phishing/malware/fraud sin campaña
.venv\Scripts\python engine\campaign_match.py cases\2026\11 --ref cases\2026 --caso 66aa59ef  :: un caso concreto
```

**`ioc_export.py`** reúne los IOC de `iocs_for_blocking` e `iocs_for_monitoring` de los casos phishing, malware y fraud (con `--incluir-suspicious`, también los suspicious), los deduplica y agrega campañas, número de casos y fechas. Reglas: no propone bloquear dominios de plataformas compartidas (`share.google`, `sendgrid.net`, `docusign.net`...), bloquea el host exacto en hostings con subdominio por cliente (`cloudapp.azure.com`, `host.secureserver.net`), limpia las URL de query y de rutas con el correo de la víctima, y deja en `monitorear` las IPs de grandes proveedores y los IOC cuyo contexto dice solo vigilar. Los dominios a excluir se amplían con `--nobloquear archivo.txt`.

```bat
.venv\Scripts\python engine\ioc_export.py cases\2026\10 cases\2026\11 --output storage\ioc-bloqueo.csv
.venv\Scripts\python engine\ioc_export.py cases\2026\11 --formato txt --solo-campana CMP-202611-01   :: solo valores a bloquear
```

## Pruebas

```bash
.venv/bin/python -m unittest discover -s tests -v
```

```bat
:: Windows (cmd)
.venv\Scripts\python -m unittest discover -s tests -v
```

Las pruebas usan mensajes sintéticos; no ejecutan muestras ni realizan conexiones de red. La configuración MCP se valida sobre las plantillas `mcp.json.example`, no sobre los `mcp.json` locales con credenciales. El test de `.kiro/settings/mcp.json` se omite si ese archivo local no existe.
