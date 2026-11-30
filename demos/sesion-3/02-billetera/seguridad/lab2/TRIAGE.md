# TRIAGE — Billetera UCP · Lab 2 (Sesión 3)

Triaje de los hallazgos de las tres fuentes (SAST Semgrep, DAST ZAP y revisión manual ASVS 5.0 L1) contra la app `insegura` (`127.0.0.1:5005`). Para cada uno: severidad, si es verdadero/falso positivo, mapeo ASVS/OWASP, estado y evidencia.

- **Fecha:** 2026-11-14 · **Autor:** wamg-85
- **Convención de estado:** `Corregido` (kata con prueba) · `Aceptado` (riesgo bajo asumido en el laboratorio) · `Falso positivo`.

## 1. SAST — Semgrep (14 hallazgos)

Config: `p/owasp-top-ten` + `p/secrets` + reglas custom `../01-semgrep/reglas-billetera.yml`. SARIF: `semgrep.sarif`.

| Regla | Ubicación | Sev. | ¿Real? | ASVS / OWASP | Estado |
|---|---|---|---|---|---|
| `insecure-hash-algorithm-md5` / `hash-rapido-para-claves` | app.py:56,60 | Alta | ✔ Verdadero | V6.2 / A02:2021 | **Corregido** (`v6_claves`, Argon2id) |
| `jwt-python-hardcoded-secret` / `secreto-en-el-codigo` | app.py:91,95 | Alta | ✔ Verdadero | V9 / A07:2021 | **Corregido** (`v9_jwt`, secreto del entorno) |
| `unverified-jwt-decode` / `jwt-sin-verificar-firma` | app.py:101 | Crítica | ✔ Verdadero | V9.1.1 / API2:2023 | **Corregido** (`v9_jwt`, firma verificada) |
| `aes-modo-ecb` | app.py:75,80 | Alta | ✔ Verdadero | V11 / A02:2021 | **Corregido** (`v11_cripto`, AES-GCM) |
| `secreto-en-el-codigo` (LLAVE_DATOS) | app.py:69 | Alta | ✔ Verdadero | V11 (gestión de llaves) | **Corregido** (`v11_cripto`, llave del entorno) |
| `columna-desde-la-peticion` / `tainted-sql-string` | app.py:160 | Alta | ✔ Verdadero | V8.2 / API3:2023 | **Corregido** (`api3_propiedades`, lista blanca) |
| `avoid_app_run_with_bad_host` (host 0.0.0.0) | app.py:183 | Media | ◐ Matizado | V13 | **Aceptado** — ver nota (A) |

> **Nota (A):** `app.run(host="0.0.0.0")` corre **dentro** del contenedor, que `docker-compose.yml` publica solo en `127.0.0.1:5005`; no queda expuesto a la red. Se mantiene para que el contenedor sea accesible por el mapeo de puertos. Riesgo mitigado por el binding del compose; no es una kata.

## 2. DAST — OWASP ZAP (6 WARN / 116 PASS)

Escaneo de API por OpenAPI, autenticado con token de Ana, dentro de la red Docker. Reporte: `zap.html`.

| Alerta ZAP | Sev. | ¿Real? | ASVS | Estado |
|---|---|---|---|---|
| Buffer Overflow (500 en `?limite=20`) | Media | ✖ **Falso positivo** | — | **Falso positivo** — ZAP marca como "overflow" un `500` por `int()` inválido; la causa real es falta de validación de `limite` → ver manual #M4 |
| X-Content-Type-Options Header Missing | Baja | ✔ Verdadero | V13 | **Aceptado** (bajo; añadir `nosniff` en el proxy/endurecimiento) |
| Cross-Origin-Resource-Policy Header Missing | Baja | ✔ Verdadero | V13 | **Aceptado** (bajo) |
| Server Leaks Version Information (`Server` header) | Baja | ✔ Verdadero | V13 | **Aceptado** (bajo; ocultar banner Werkzeug en prod) |
| Unexpected Content-Type (404 JSON) | Baja | ◐ Ruido | — | **Aceptado** (respuestas JSON de error; sin impacto) |
| A Server/Client Error response code | Info | ◐ Ruido | — | **Aceptado** (informativo) |

> ZAP **no reportó** ninguna de las fallas de autorización/autenticación de alto impacto. Es la demostración del lab: el DAST sin lógica de negocio no ve BOLA, asignación masiva, JWT forjado ni enumeración.

## 3. Revisión manual ASVS 5.0 L1 (lo que las herramientas NO ven)

Evidencia cruda en `evidencia-manual.txt`.

| # | Hallazgo | Sev. | ASVS / OWASP | Evidencia | Estado |
|---|---|---|---|---|---|
| M1 | **BOLA** — Ana lee la cuenta 2 de Beto | **Crítica** | V8.1.1/V8.3.1 · API1:2023 | `GET /api/cuentas/2/movimientos` con token de Ana → movimientos de Beto | **Corregido** (`api1_bola`; ajena → 404) |
| M2 | **Asignación masiva** — Ana se hace admin | **Crítica** | V8.2 · API3:2023 | `PATCH /api/perfil {"rol":"admin","saldo":999999999}` → aplicado | **Corregido** (`api3_propiedades`; lista blanca, 400) |
| M3 | **Exposición de datos** — perfil con `hash_clave` y documento | Alta | V8.2/V14 · API3:2023 | `GET /api/perfil` incluye `hash_clave` | **Corregido** (sin hash; documento `******3456`) |
| M4 | **Consumo de recursos** — `limite` sin tope | Alta | V4/V2 · API4:2023 | `?limite=999999` sin acotar; `?limite=-1` y `=todo` → 500 | **Corregido** (`api4_recursos`; 1–100 o 400) |
| M5 | **Enumeración de usuarios** — 404 vs 401 | Media | V6.3 · API2:2023 | `pedro`→404, `ana`(clave mala)→401 | **Corregido** (`v6_fuerza`; 401 genérico) |
| M6 | **Fuerza bruta** — sin bloqueo | Alta | V6.3.1 · API2:2023 | 10 fallos de `ana` sin bloqueo | **Corregido** (`v6_fuerza`; 429 tras 5) |
| M7 | **JWT forjado** — `alg:none` aceptado | **Crítica** | V9.1.1/V9.1.2 · API2:2023 | token `alg:none` para `admin` → perfil 200 | **Corregido** (`v9_jwt`; firma + allowlist) |

## Resumen del triaje

- **Verdaderos positivos corregidos con prueba:** 13 (6 de Semgrep + 7 manuales), todos con kata y test verde.
- **Falsos positivos:** 1 (ZAP "Buffer Overflow"; en realidad validación de `limite`, cubierta por M4).
- **Aceptados (riesgo bajo, laboratorio):** cabeceras de seguridad y banner de versión (ZAP) + host 0.0.0.0 (mitigado por el binding 127.0.0.1 del compose).
- **Verificación:** `bash katas.sh` → **35/35**. Funcionalidad legítima conservada.

### Lección

El SAST encontró **patrones de código** (MD5, ECB, secretos, columna dinámica). El DAST encontró **cabeceras** y un falso positivo. **Las 5 fallas de autorización/sesión más graves (BOLA, asignación masiva, JWT forjado, enumeración, fuerza bruta) solo aparecieron en la revisión humana con ASVS.** Un "ZAP limpio" no significa una app segura.
