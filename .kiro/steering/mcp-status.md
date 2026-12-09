---
inclusion: always
---
# Estado conocido de fuentes MCP

Revisado el 2026-12-07. Si una fuente de esta lista vuelve a funcionar, actualiza este archivo.

`darknet` se quitó del power `threat-intelligence` el 2026-12-07. No lo uses; para reputación usa `extracted/reputation.json` y GTI.

No las consultes; registra la limitación en el informe y sigue:

- `exposure-hunting` → `cisco-secure-access`: el servidor no expone herramientas.
- `exposure-hunting` → `cisco-email` (SMA): `get_cluster_health` da `404` (rutas `/version` y las del ESA no existen en esta versión); ignóralo. Message Tracking (`search_message_tracking`) funciona, solo lectura, verificado el 2026-12-08.
  - Pasa siempre `startDate` y `endDate` en ISO8601 con segundos `00` (ej. `2026-12-08T00:00:00.000Z`). Las fechas por defecto del servidor llevan segundos distintos de 0 y la API responde `404`.

Funcionan:

- `static-analysis` → `remnux` (Docker por HTTP). Las tools solo ven el host REMnux: `upload_from_host` no acepta rutas de la estación. Los adjuntos de riesgo llegan por `engine/remnux_stage.py` (en la ingesta); su ruta está en `extracted/remnux_stage.json` → `mcp_path`. La sesión puede caducar (`Server not initialized`): reintenta una vez tras reactivar el Power.
- `exposure-hunting` → `falcon-mcp`, solo lectura (NG-SIEM, detecciones, intel).
- `exposure-hunting` → `panos` (Panorama, solo lectura). Verificado el 2026-12-07 con `get_firewall_info`. Usa solo herramientas `[READ-ONLY]`; las `[MODIFIES CONFIG]` no se invocan.
- `threat-intelligence` → `gti-agentic`, reservado a escalados o campañas.

Reputación VirusTotal: la da `engine/reputation.py` en `extracted/reputation.json`. Léela antes de cualquier consulta MCP.
