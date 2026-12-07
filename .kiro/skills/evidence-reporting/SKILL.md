---
name: "evidence-reporting"
description: "Actualiza el tracking JSON del expediente, consolida hallazgos y redacta un informe proporcional a las evidencias disponibles."
---

# Tracking e informe

1. Lee `analysis/state.json` y `analysis/findings.json` del caso activo antes de escribirlos. Conserva los hallazgos existentes: añade, corrige o deduplica, pero no reemplaces el archivo sin haberlo leído. `case.json` es el manifiesto de ingestión y no debe modificarse.
2. Después de cada etapa, actualiza solo la entrada correspondiente en `analysis/state.json` con ediciones puntuales, no reescribiendo el archivo entero: `status`, `input_fingerprint`, `note`, `updated_utc`, `started_utc`, `completed_utc` y `authorization_reference` cuando corresponda. La etapa `report` no tiene fingerprint en `case.json`: deja `input_fingerprint` vacío.
3. Estados permitidos: `pending`, `running`, `completed`, `skipped`, `not_applicable`, `failed`. Para `skipped`/`failed`, escribe una razón breve. No marques `completed` sin resultado observado.
4. Usa exactamente el fingerprint correspondiente de `case.json`: `triage`, `url_analysis`, `ioc_analysis`, `static_analysis`, `reverse_engineering` o `dynamic_analysis`. No calcules hashes con el LLM.
5. Si una etapa está `completed` con el mismo fingerprint, reutiliza el resultado. Si el fingerprint cambió, no reemplaces evidencia: requiere expediente/revisión nueva.
6. Registra hallazgos en `analysis/findings.json`, en la lista `findings`. Cada hallazgo es un objeto con **exactamente** estos campos, todos presentes (el validador `case_set.py validar` rechaza el caso si falta `id`, `title`, `observation`, `interpretation` o `created_utc`):

   ```json
   {"id": "F001", "category": "url", "title": "Botón hacia VM de Azure",
    "observation": "Hechos vistos: qué, dónde y valor exacto.",
    "interpretation": "Qué significa y con qué límites.",
    "source": "extracted/urls.json", "evidence_ref": "summary.json → url_preview",
    "confidence": "high", "severity": "high", "indicator": "pdf-83f4b164.eastus.cloudapp.azure.com",
    "created_utc": null}
   ```

   - `id`: `F001`, `F002`... correlativo dentro del caso; no reutilices un id existente.
   - `category`: tema del hallazgo, uno de `sender`, `authentication`, `content`, `url`, `attachment`, `infrastructure`, `ioc`, `campaign`, `exposure`, `assessment`. `observed`/`inferred` no son categorías.
   - `observation` lleva solo lo observado; `interpretation`, lo inferido. Nunca vacíos: si un hallazgo no tiene inferencia propia, escribe en `interpretation` una frase breve fiel a lo observado, sin añadir hechos.
   - `confidence` y `severity` del hallazgo, con el vocabulario del punto 8 (`none` para informativos).
   - `source`, `evidence_ref` e `indicator`: el artefacto o herramienta, la referencia concreta y el valor (dominio, URL, IP, hash, cuenta). Si no hay, `"no consta"`; no inventes valores.
   - No uses campos alternativos (`type`, `classification`, `detail`, `description`, `evidence`): el contenido va en los campos anteriores.
   - Deduplica por categoría + título + evidence_ref + indicador.
6b. Horas: no tienes reloj. No inventes horas ni pongas horas redondas aproximadas. Deja en `null` `created_utc` de los hallazgos y `updated_utc`, `started_utc`, `completed_utc` y `finalized_utc` cuando no conozcas la hora real. Al terminar el lote, el coordinador ejecuta `case_set.py cerrar --aplicar`, que rellena esos campos con la hora real del sistema y cierra las etapas que sigan abiertas. Sí copia horas que aparezcan en una salida de herramienta (por ejemplo, el timestamp de un probe o de un evento de Falcon).
7. Guarda detalles extensos en el artefacto original de la herramienta, cuando exista; en `findings.json` guarda una síntesis breve y la referencia. No copies dumps, blobs ni cuerpos completos.
8. El veredicto debe ser uno de: `phishing`, `malware`, `fraud`, `suspicious`, `spam`, `legitimate`, `inconclusive`. Severidad: `critical`, `high`, `medium`, `low`, `none`, `unknown`. Confianza: `high`, `medium`, `low`, `unknown`.
9. Finaliza solo cuando triage y todas las ramas aplicables estén resueltas. Actualiza `verdict`, `severity`, `confidence`, `finalized=true`, `finalized_utc` y `updated_utc` en `state.json` (horas según el punto 6b); después genera `report/final-report.md` desde los hallazgos persistidos. Antes de finalizar, deja cada etapa en un estado final (`completed`, `skipped`, `not_applicable` o `failed`): ninguna en `pending` ni `running`. Las que no ejecutaste van `skipped` con el motivo.
   - Si quedan comprobaciones que el pipeline no puede resolver (confirmación de negocio, sandbox, exposición interna), finaliza igualmente y regístralas en `pending_verifications`: una lista de objetos `{item, owner, impact_if_negative}`. Repite la lista en la sección "Verificaciones pendientes" del informe. Un caso solo está cerrado del todo con `pending_verifications` vacío. Ver `docs/TRACKING.md`.
9b. Mínimos según el veredicto:
   - `phishing`, `fraud` o `malware`: cadena de redirección obtenida con el probe de `url-analysis` (o el motivo concreto por el que no se pudo seguir: sin enlaces clicables, REMnux caído, `antibot_gate`, `login_page`; "prohibido por regla" no es un motivo válido), reputación de los destinos, correlación de campaña, exposición interna (hallazgo `exposure` propio o referenciado) o su ausencia registrada en `pending_verifications`, y tabla de IOC para bloqueo.
   - `spam` o `legitimate`: autenticación, motivo del veredicto y recomendación.
   - Severidad de hallazgo informativo: `none`, no `informational`. Cada hallazgo sigue el esquema del punto 6, también en los cierres abreviados por referencia a otro caso.
10. El informe estándar es conciso: resumen, alcance, evidencias principales, veredicto, limitaciones y recomendaciones. Añade secciones técnicas de URL, archivo, IOC o MITRE ATT&CK solo si existen evidencias suficientes.
11. No releas el correo completo para redactar el informe. Usa `summary.json`, resultados específicos y referencias a evidencias.
