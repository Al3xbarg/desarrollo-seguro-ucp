# Informe de seguridad — Lab Log4Shell

| | |
|---|---|
| **Integrantes** | Ana Sofia Rojas Cortés (@SofiaaCortes) · Alexander Barrera Garzón (@Al3xbarg) |
| **Fecha** | 2026-11-29 21:43 |
| **Repositorio** | Al3xbarg/desarrollo-seguro-ucp |
| **Rama** | `lab/al3xbarg-log4shell` |
| **Herramientas** | gitleaks · semgrep · osv-scanner · trivy + IA (`openai/gpt-oss-120b`) |

## 1. Vulnerabilidad descubierta

El escaneo de dependencias (SCA) detectó **Log4Shell — CVE-2021-44228** en
`org.apache.logging.log4j:log4j-core@2.14.1`: ejecución remota de código (RCE)
crítica cuando la aplicación registra texto controlado por el atacante.

**Hallazgos del gate (antes del parche):** 18 — veredicto **🚫 BLOQUEADO** (exit 1)

| Herramienta | Severidad | Regla / CVE | Ubicacion |
|---|---|---|---|
| deps | HIGH | GHSA-qv9r-c865-cp47 | org.apache.logging.log4j:log4j-api@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-3pxv-7cmr-fjr4 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-6hg6-v5c8-fphq | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-7rjr-3q55-vv33 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-8489-44mv-ggj8 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-h383-gmxw-35v2 | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-jfh8-c2jp-5v3q | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-p6xc-xr62-6r2g | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| deps | HIGH | GHSA-vc5p-v9hr-52mj | org.apache.logging.log4j:log4j-core@2.14.1 (pom.xml) |
| trivy | MEDIUM | CVE-2026-49844 | org.apache.logging.log4j:log4j-api@2.14.1 |
| trivy | CRITICAL | CVE-2021-44228 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | CRITICAL | CVE-2021-45046 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | HIGH | CVE-2021-45105 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2021-44832 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2025-68161 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2026-34477 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2026-34479 | org.apache.logging.log4j:log4j-core@2.14.1 |
| trivy | MEDIUM | CVE-2026-34480 | org.apache.logging.log4j:log4j-core@2.14.1 |

## 2. Análisis con IA

### 🤖 Explicacion y remediacion (IA)

**Riesgo principal:** La versión 2.14.1 de Log4j contiene vulnerabilidades críticas que permiten ejecución remota de código (RCE) y denegación de servicio, exponiendo la aplicación a compromisos graves.

- **GHSA‑qv9r‑c865‑cp47** – Vulnerabilidad de deserialización en `log4j-api`. Permite que datos manipulados desencadenen código arbitrario.  
  **Fix:** Actualizar `log4j-api` a **2.26.1** (o la última 2.x).

- **GHSA‑3pxv‑7cmr‑fjr4**, **GHSA‑6hg6‑v5c8‑fphq**, **GHSA‑7rjr‑3q55‑vv33**, **GHSA‑8489‑44mv‑ggj8**, **GHSA‑h383‑gmxw‑35v2**, **GHSA‑jfh8‑c2jp‑5v3q**, **GHSA‑p6xc‑xr62‑6r2g**, **GHSA‑vc5p‑v9hr‑52mj** – Conjunto de vulnerabilidades en `log4j-core` (incluye Log4Shell, bypass de filtros y exposición de datos). Todas son explotables vía mensajes de registro.  
  **Fix:** Sustituir `log4j-core` por **2.26.1** (versión estable más reciente).

- **CVE‑2021‑44228** – “Log4Shell”. RCE a través del parámetro `${jndi:ldap://…}`.  
  **Fix:** Subir a **log4j‑core 2.26.1** (2.17.1 solo cubre CVE‑2021, no los posteriores).

- **CVE‑2021‑45046** – Bypass de mitigaciones de Log4Shell, permite RCE parcial.  
  **Fix:** Igual que arriba, usar **2.26.1**.

- **CVE‑2021‑45105** – Denegación de servicio por bucle de recursión en patrones de logging.  
  **Fix:** Actualizar a **2.26.1**.

- **CVE‑2021‑44832** – Información sensible en mensajes de error.  
  **Fix:** Versión **2.26.1**.

- **CVE‑2025‑68161**, **CVE‑2026‑34477**, **CVE‑2026‑34479**, **CVE‑2026‑34480**, **CVE‑2026‑49844** – Vulnerabilidades recientes de RCE y DoS en `log4j-api/core`.  
  **Fix:** Subir **ambas dependencias** a **2.26.1** (o la última 2.x disponible).

**Paso concreto:** Edita `pom.xml` y reemplaza:

```xml
<log4j.version>2.14.1</log4j.version>
```

por

```xml
<log4j.version>2.26.1</log4j.version>
```

o la versión más reciente de la rama 2.x, y ejecuta `mvn clean install` para validar que ya no aparecen vulnerabilidades.

## 3. Remediación aplicada

Se actualizó `log4j-api` y `log4j-core` a **2.26.1** en `pom.xml`.

> **Lección:** 2.17.1 corrige los CVE de 2021, pero el escaneo aún marcaba CVEs
> de 2025/2026 en log4j; por eso no basta y se sube a la última 2.x estable (2.26.1).

**Hallazgos del gate (después del parche):** 0 — veredicto **✅ PASA** (exit 0)

_Sin hallazgos._

## 4. Evidencia

- Pull Request y corridas del gate (rojo → verde) en GitHub Actions del repo Al3xbarg/desarrollo-seguro-ucp.
- Este informe: `seclab/ci-demo-app/REPORTE.md` (en el repo) + subido a **Moodle**.

## Conclusión

El pipeline **bloqueó el merge** hasta corregir la dependencia; la **IA** explicó el
riesgo y la remediación. El gate se re-evalúa contra bases de vulnerabilidades
actualizadas, por eso un fix "histórico" (2.17.1) puede no bastar hoy.

---
_Generado con `seclab/bin/informe.sh` el 2026-11-29 21:43._
