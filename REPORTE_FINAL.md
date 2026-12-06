# Reporte Final — Laboratorio de Seguridad sobre una API REST

**Proyecto:** Ciclo completo de seguridad (Red Team → Blue Team → Gobierno → Re-prueba) sobre una API REST intencionalmente vulnerable.
**Autor:** Titan Alexis (Santiago Fuentes Torres)
**Carrera:** Ingeniería en Sistemas Computacionales
**Fecha:** 6 de diciembre de 2026
**Entorno:** Docker (WSL2), laboratorio ético, autorizado y aislado.

> Este documento consolida el contexto del proyecto y los reportes de las cuatro fases.
> Los informes detallados en Word y la evidencia cruda están en las carpetas
> `evidencias_BlueTeam/`, `evidencias_Gobierno/` y `evidencias_Fase4/`.

---

## Tabla de contenido

1. [Contexto y objetivo del proyecto](#1-contexto-y-objetivo-del-proyecto)
2. [Arquitectura del laboratorio](#2-arquitectura-del-laboratorio)
3. [La API vulnerable](#3-la-api-vulnerable)
4. [Fase 0 — Infraestructura](#fase-0--infraestructura)
5. [Fase 1 — Equipo Rojo (pentest)](#fase-1--equipo-rojo-pentest)
6. [Fase 2 — Equipo Azul (detección con Wazuh)](#fase-2--equipo-azul-detección-con-wazuh)
7. [Fase 3 — Gobierno y hardening](#fase-3--gobierno-y-hardening)
8. [Fase 4 — Re-prueba y medición](#fase-4--re-prueba-y-medición)
9. [Matriz de trazabilidad completa](#9-matriz-de-trazabilidad-completa)
10. [Resultados globales](#10-resultados-globales)
11. [Trabajo futuro](#11-trabajo-futuro)
12. [Marcos de referencia](#12-marcos-de-referencia)
13. [Anexo: lecciones técnicas](#13-anexo-lecciones-técnicas)

---

## 1. Contexto y objetivo del proyecto

Construir un laboratorio que recorra el **ciclo completo de seguridad** sobre una API REST intencionalmente vulnerable:

- **Equipo Rojo (pentest):** explotar vulnerabilidades.
- **Equipo Azul (detección):** detectar los ataques con Wazuh (SIEM).
- **Gobierno:** hardening, segmentación, Zero Trust y cumplimiento (ISO 27001, NIST CSF).
- **Re-prueba:** medir la mejora tras el endurecimiento.

**Meta final:** una matriz de trazabilidad `ataque → log → regla → alerta → control`, y medir cuantitativamente la mejora tras el hardening.

Todo corre en **contenedores Docker** sobre Windows + Docker Desktop (backend WSL2). No se usan máquinas virtuales: "el SO vive en el contenedor" (imágenes base `debian:bookworm-slim`).

---

## 2. Arquitectura del laboratorio

Cuatro contenedores. La arquitectura evolucionó de una red única (`redlab`) a una **red segmentada en tres zonas** durante la Fase 3.

| Contenedor | Base / Imagen | Rol |
|---|---|---|
| `lab-api` | Debian + Python/Flask | API REST vulnerable (víctima) |
| `lab-nginx` | `nginx:stable` | Proxy inverso, única puerta de entrada (puerto 8081) |
| `lab-atacante` | Debian + nmap, sqlmap, curl, nc | Equipo Rojo |
| `lab-wazuh` | `FROM wazuh/wazuh-manager:4.12.0` | SIEM (solo manager) |

**Segmentación de red final (Fase 3):**

| Zona | Tipo | Contenedores | Propósito |
|---|---|---|---|
| `frontend` | bridge (con egress) | nginx, atacante | Zona expuesta / caja de pentest |
| `backend` | **internal** (sin internet) | nginx, api | App aislada; sin egress |
| `siem` | **internal** | wazuh | SIEM aislado; ingiere logs por volumen |

- **Volumen compartido `apilogs`:** la API escribe `/var/log/api/api.log`; Wazuh lo lee en `:ro`.
- La API publica solo en `127.0.0.1:5000`; la entrada real es Nginx en `127.0.0.1:8081`.

---

## 3. La API vulnerable

Tres vulnerabilidades intencionales (versión de Fase 1, preservada en `api/app_vulnerable.py`):

| Endpoint | Vulnerabilidad | OWASP API / MITRE |
|---|---|---|
| `POST /login` | Inyección SQL / bypass de autenticación (concatenación en el query) | API8:2023 / T1190 |
| `GET /users/<id>` | BOLA / IDOR (no valida propiedad del objeto) | API1:2023 / T1190 |
| `POST /ping` | Inyección de comandos / RCE (`os.popen` con entrada del usuario) | / T1190, T1059.004 |

**Usuarios semilla:** `admin/s3cr3t` (saldo 100000), `mauricio/1234` (500), `aaron/abcd` (750).

La API registra cada petición como **JSON** en `/var/log/api/api.log` con los campos: `event`, `ts`, `srcip`, `method`, `path`, `body` (una línea JSON por petición, para que el decoder JSON de Wazuh la parsee).

---

## Fase 0 — Infraestructura

**Estado: COMPLETA.** Se construyó y validó el entorno de 4 contenedores en red Docker, el volumen compartido de logs y la publicación de la API a través de Nginx. Operación:

```bash
docker compose up -d --build     # levantar todo
docker compose ps                # estado
docker compose down              # apagar
```

---

## Fase 1 — Equipo Rojo (pentest)

**Estado: COMPLETA.** Se ejecutaron y evidenciaron 4 ataques desde `lab-atacante`. Todos tuvieron éxito sobre la API vulnerable.

| # | Ataque | Comando (resumen) | Resultado |
|---|---|---|---|
| 1 | Reconocimiento | `nmap -sV -p- api` | Descubre la API en el puerto 5000 (Werkzeug/Flask) |
| 2 | SQLi / bypass | `POST /login` con `admin' -- ` | **Éxito:** ingresa como `admin` sin contraseña |
| 3 | BOLA / IDOR | `for i in 1..5: GET /users/$i` | **Éxito:** lee saldos de otros usuarios |
| 4 | Inyección de comandos | `POST /ping` con `127.0.0.1; id` | **Éxito:** RCE, `id` devuelve `uid=0(root)` |

> Entregable: `Reporte_Pentest_Fase1.docx`.

---

## Fase 2 — Equipo Azul (detección con Wazuh)

**Estado: COMPLETA.** Solo el manager de Wazuh (ligero), sin indexer ni dashboard; las alertas se ven en `/var/ossec/logs/alerts/alerts.log`. Las reglas se hornean en la imagen (`wazuh/local_rules.xml`).

### Reglas personalizadas

| ID | Nivel | Detecta | Mecanismo / MITRE |
|---|---|---|---|
| 100100 | 0 | Petición de la API (base) | `decoded_as json`, `event=api_request` |
| 100101 | 12 | Inyección de comandos | `body` pcre2 ``[;|`]|$(|&&`` — T1190, T1059.004 |
| 100102 | 12 | Inyección SQL | `body` pcre2 `'--`, `' or`, `union select` — T1190 |
| 100103 | 3 | Consulta a `/users/<id>` | `path` pcre2 `^/users/\d+$` (base de correlación) |
| 100104 | 10 | Enumeración BOLA/IDOR | `if_matched_sid 100103` + `same_source_ip`, `frequency 2` / 60 s — T1190 |

### Resultados

- **SQLi (100102)**, **inyección de comandos (100101)** y **BOLA por frecuencia (100104)** detectados en vivo, validados en `alerts.log` y con `wazuh-logtest`.
- La regla 100104 correlaciona por IP de origen (`<same_source_ip/>`), demostrando enumeración desde un mismo atacante.
- **Hallazgo corregido:** la API registraba el campo como `src`; Wazuh mapea `srcip` a su campo estándar de IP de origen. Sin el cambio `src → srcip`, la correlación de 100104 no funcionaba.
- **Brecha documentada:** Nmap (escaneo de red) **no** deja rastro en el log de la aplicación, por lo que no genera alerta (un SIEM basado en logs de app no ve el tráfico de red).

> Entregable: `evidencias_BlueTeam/Informe_Fase2_BlueTeam.docx`.

---

## Fase 3 — Gobierno y hardening

**Estado: COMPLETA.** Se redujo el riesgo endureciendo el entorno y alineándolo a marcos internacionales.

### 3.1 Línea base ("antes")

| Herramienta | Métrica ANTES |
|---|---|
| docker-bench-security (CIS Docker) | Score 10/100 · 87 WARN |
| Lynis 3.0.8 (Debian de `lab-api`) | hardening index 58/100 |

### 3.2 Erradicación de vulnerabilidades (`api/app.py` endurecido)

| Vulnerabilidad | Corrección |
|---|---|
| SQLi | Consulta parametrizada (`?`) + hash de contraseñas (werkzeug) |
| BOLA | **JWT** obligatorio + **autorización por objeto** (403 si no es el propietario) |
| RCE | Validación estricta de entrada + `subprocess` **sin shell** + timeout |

Autenticación añadida: **JWT HS256 de vida corta (15 min)**, secreto por variable de entorno.

### 3.3 Hardening de contenedores (CIS Docker)

Medidas en `docker-compose.yml` + `api/Dockerfile`: usuario **no-root** (API uid 1000), `read_only` + `tmpfs`, `cap_drop ALL`, `no-new-privileges`, límites `mem/cpu/pids`, `healthcheck`.

**Resultado:** hallazgos WARN de docker-bench sobre contenedores `lab-*`: **45 → 19 (−58 %)**.

### 3.4 Segmentación de red

Tres zonas (ver [Arquitectura](#2-arquitectura-del-laboratorio)): el atacante **no** alcanza la API directamente y la API **no** tiene salida a internet.

### 3.5 Cumplimiento (muestra de la matriz ISO/NIST)

| Medida | ISO 27001:2022 | NIST CSF 2.0 |
|---|---|---|
| SQL parametrizado + codificación segura | A.8.28, A.8.25 | PR.PS, PR.DS |
| Autenticación JWT + autorización por objeto | A.5.15–A.5.18 | PR.AA |
| Contenedores no-root + `cap_drop` + `no-new-priv` | A.8.2, A.8.9 | PR.PS |
| Segmentación de red + egress restringido | A.8.20, A.8.22, A.8.23 | PR.IR |
| Logging + monitoreo (Wazuh) | A.8.15, A.8.16 | DE.CM, DE.AE |

> Entregable: `evidencias_Gobierno/` (7 evidencias) + `Informe_Fase3_Gobierno.docx`.

---

## Fase 4 — Re-prueba y medición

**Estado: COMPLETA.** Se repitieron los ataques de Fase 1 sobre el entorno endurecido.

| Ataque | Fase 1 | Fase 4 |
|---|---|---|
| SQLi / bypass | Éxito (entra como admin) | **Bloqueado (401)** + detectado (100102) |
| BOLA / IDOR | Éxito (saldos ajenos) | **Bloqueado (401×5)** + detectado (100104) |
| Inyección de comandos | Éxito (RCE root) | **Bloqueado (401)** + detectado (100101) |
| Nmap recon | Alcanzaba `api:5000` | **API inalcanzable** (segmentación) |

**Métricas (ataques de aplicación):** 100 % bloqueados (3/3), 100 % detectados (3/3), tiempo a la alerta **< 1 s** (sub-segundo).

> Entregable: `evidencias_Fase4/` + `Informe_Fase4_RePrueba.docx`.

---

## 9. Matriz de trazabilidad completa

Entregable central del proyecto: cada ataque trazado a través de todo el ciclo defensivo.

| Ataque | MITRE | Log (evidencia) | Regla | Alerta | Control (Fase 3) | Resultado (Fase 4) |
|---|---|---|---|---|---|---|
| SQLi / bypass auth | T1190 | `body: admin' --` | 100102 | Sí (12) | SQL parametrizado + hash | Bloqueado + detectado |
| BOLA / IDOR | T1190 | ráfaga `GET /users/<id>` | 100103+100104 | Sí (10) | JWT + autorización por objeto | Bloqueado + detectado |
| Inyección de comandos / RCE | T1190, T1059.004 | `body: ; id` | 100101 | Sí (12) | Sin shell + validación | Bloqueado + detectado |
| Reconocimiento (nmap) | T1046 | sin rastro en la app | — | No | Segmentación de red | No detectado; API inalcanzable |

---

## 10. Resultados globales

| Indicador | Antes (Fase 1) | Después (Fase 4) |
|---|---|---|
| Vulnerabilidades explotables | 3 / 3 | **0 / 3** |
| Ataques de aplicación bloqueados | 0 % | **100 %** |
| Ataques de aplicación detectados | — (sin SIEM) | **100 %** |
| Tiempo a la alerta | — | **< 1 s** |
| Hallazgos CIS Docker (`lab-*`) | 45 WARN | **19 WARN (−58 %)** |
| Alcance de red de la API | expuesta | aislada (sin egress, tras el proxy) |

**El ciclo completo quedó ejecutado, medido y documentado.**

---

## 11. Trabajo futuro

- **MFA (TOTP)** en el login, completando el control de autenticación.
- **Validación del JWT en el proxy** (OpenResty con `lua-resty-jwt` o Traefik): Nginx open source no valida JWT de forma nativa.
- **Atribución de IP real** del atacante vía cabecera `X-Forwarded-For` (hoy las alertas muestran la IP de Nginx).
- **Detección de red** (IDS/NIDS) para cerrar la brecha de reconocimiento.
- **Segmentación a nivel de host** con la cadena `DOCKER-USER` (iptables), evaluando el impacto sobre otros contenedores.
- **Endurecimiento del SO interno** guiado por Lynis: umask 027, política de contraseñas, `auditd`, scanner de malware (rkhunter), actualización de paquetes.

---

## 12. Marcos de referencia

MITRE ATT&CK · OWASP API Security Top 10 (2023) · OWASP Top 10 · CIS Controls/Benchmarks · ISO/IEC 27001:2022 y 27002 · NIST CSF 2.0 · NIST SP 800-61 (respuesta a incidentes).

**Restricciones éticas:** solo actividades éticas, autorizadas y en laboratorio aislado. Enfoque defensivo, de auditoría y documentación.

---

## 13. Anexo: lecciones técnicas

- **Logging para Wazuh:** la API debe loguear JSON puro (una línea por petición, sin prefijo de timestamp) y nombrar la IP como `srcip` para que `<same_source_ip/>` correlacione.
- **Reglas de frecuencia:** la regla base debe tener nivel ≥ 1 (las de nivel 0 no cuentan en correlación).
- **Wazuh 4.12:** el entrypoint copia `ossec.conf` pero NO reglas/decoders; por eso se hornean con un Dockerfile propio. `ossec.conf` exige la sección `<remote>` o el manager no arranca.
- **`no-new-privileges` vs `ping`:** con `no-new-privileges`, ejecutar un binario con *file capabilities* da EPERM; se retira `cap_net_raw` de `ping` y se habilita ICMP sin privilegios con `sysctl net.ipv4.ping_group_range`.
- **docker-bench-security:** su imagen trae un cliente Docker antiguo; ejecutar con `DOCKER_API_VERSION=1.40`. En Docker Desktop/WSL2 no usar `--net/--pid host` (rompe el socket).
- **Fragilidad del upstream de Nginx:** resuelve el nombre `api` al arrancar y entra en bucle si no está disponible; recrear con Compose restaura los alias de red.
- **Windows/PowerShell:** los ataques con comillas van DENTRO del contenedor (bash); PowerShell corrompe el JSON y añade BOM al canalizar texto.

---

*Documento generado como cierre del proyecto. Para el detalle y la evidencia cruda, consultar los informes Word y las carpetas de evidencias de cada fase.*
