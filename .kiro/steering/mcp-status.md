---
inclusion: always
---
# Estado conocido de fuentes MCP

Revisado el 2026-12-07. Si una fuente de esta lista vuelve a funcionar, actualiza este archivo.

`darknet` se quitó del power `threat-intelligence` el 2026-12-07. No lo uses; para reputación usa `extracted/reputation.json` y GTI.

No las consultes; registra la limitación en el informe y sigue:

- `exposure-hunting` → `cisco-secure-access`: el servidor no expone herramientas.
- `exposure-hunting` → `cisco-email` (SMA): funciona, solo lectura. `get_cluster_health` y `find_phishing_campaign_impact` verificados el 2026-12-09 tras el commit `3d9f565` (fechas por defecto corregidas).
  - En `get_cluster_health`, el SMA es fiable. Las sondas del ESA devuelven `404` y no indican fallo; `reachable` solo significa que el equipo responde.

Funcionan:

- `static-analysis` → `remnux` (Docker por HTTP). Las tools solo ven el host REMnux: `upload_from_host` no acepta rutas de la estación. Los adjuntos de riesgo llegan por `engine/remnux_stage.py` (en la ingesta); su ruta está en `extracted/remnux_stage.json` → `mcp_path`. La sesión puede caducar (`Server not initialized`): reintenta una vez tras reactivar el Power.
- `exposure-hunting` → `falcon-mcp`, solo lectura (NG-SIEM, detecciones, intel).
- `exposure-hunting` → `panos` (Panorama, solo lectura). Verificado el 2026-12-07 con `get_firewall_info`. Usa solo herramientas `[READ-ONLY]`; las `[MODIFIES CONFIG]` no se invocan.
- `threat-intelligence` → `gti-agentic`, reservado a escalados o campañas.

Reputación VirusTotal: la da `engine/reputation.py` en `extracted/reputation.json`. Léela antes de cualquier consulta MCP.
