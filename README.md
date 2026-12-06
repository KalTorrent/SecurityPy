# SecurityPy
Proyecto de entorno controlado, en el cual se ponen en practica conocimientos de blue y red team en un escenario simulado.

Ciclo completo de seguridad sobre una API REST vulnerable: Equipo Rojo (pentest) → Equipo Azul (detección con Wazuh) → Gobierno (hardening + cumplimiento) → Re-prueba (medición).

📄 **Reporte final consolidado (contexto + las 4 fases + matriz de trazabilidad):** [REPORTE_FINAL.md](REPORTE_FINAL.md)

## Puesta en marcha
```bash
docker compose up -d --build     # levantar el laboratorio
docker compose ps                # ver estado
docker compose down              # apagar
```

## Entregables por fase
| Fase | Documento / carpeta |
|---|---|
| 1 — Equipo Rojo | `Reporte_Pentest_Fase1.docx` |
| 2 — Equipo Azul | `evidencias_BlueTeam/Informe_Fase2_BlueTeam.docx` |
| 3 — Gobierno | `evidencias_Gobierno/` + `Informe_Fase3_Gobierno.docx` |
| 4 — Re-prueba | `evidencias_Fase4/` + `Informe_Fase4_RePrueba.docx` |
