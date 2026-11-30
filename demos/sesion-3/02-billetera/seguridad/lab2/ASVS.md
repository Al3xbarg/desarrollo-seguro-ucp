# Revisión humana ASVS 5.0 — Nivel 1 · Billetera UCP

- **Objetivo auditado:** API `insegura` de la Billetera UCP en `http://127.0.0.1:5005` (servicio Docker `insegura`, puerto interno 5000).
- **Estándar:** OWASP ASVS **5.0.0** (mayo 2025), **Nivel 1**. Se citan los números de requisito por capítulo.sección.requisito.
- **Alcance:** solo la app local en 127.0.0.1. Nunca contra terceros (Ley 1273 de 2009).
- **Método:** SAST (Semgrep) + DAST (OWASP ZAP) + **revisión manual** de autenticación, autorización, tokens y criptografía — lo que las herramientas automáticas no detectan.
- **Fecha:** 2026-11-14 · **Autor:** wamg-85

> **Idea clave:** ZAP terminó con **116 PASS / 6 WARN** (solo cabeceras faltantes y un falso positivo de "buffer overflow"). No vio BOLA, asignación masiva, JWT forjado ni enumeración. **"ZAP limpio" no es "app segura":** esas fallas de autorización solo las encuentra la revisión humana con ASVS.

## Leyenda

- **Cumple** — el control existe y resiste la prueba.
- **No cumple** — la prueba demuestra la falla (con evidencia).
- **No aplica** — el requisito no es pertinente para esta API.

## Resultado por requisito (versión `insegura` auditada)

| # ASVS 5.0 (L1) | Control | Veredicto | Evidencia | Corrección (kata) |
|---|---|---|---|---|
| **V6.2** Almacenamiento de credenciales | Las contraseñas se guardan con hashing lento y con sal | ❌ No cumple | `app.py:56` usa `hashlib.md5(clave)` sin sal; dos usuarios con igual clave comparten hash. Semgrep: `insecure-hash-algorithm-md5`, `hash-rapido-para-claves`. | `v6_claves`: Argon2id (`argon2-cffi`), sal por hash |
| **V6.2.1** Longitud mínima de contraseña | Longitud mínima (≥12 en este laboratorio), sin reglas de composición | ❌ No cumple | El registro acepta `123456` y `corta1`. | `v6_claves`: mínimo 12 caracteres |
| **V6.2.4 / V6.2.12** Lista de bloqueo / contraseñas filtradas | Se rechazan claves comunes o comprometidas | ❌ No cumple | Acepta `password1234` y `contraseña123` (ambas en `claves_comunes.txt`). | `v6_claves`: bloqueo contra `claves_comunes.txt` |
| **V6.3.1** Anti-fuerza bruta / credential stuffing | Límite de intentos / bloqueo por cuenta | ❌ No cumple | 10 logins fallidos seguidos de `ana` → todos `401`, ninguno bloqueado. | `v6_fuerza`: bloqueo por usuario tras 5 fallos (`429`) |
| **V6.3** Respuestas de autenticación genéricas | El error no revela si el usuario existe (anti-enumeración) | ❌ No cumple | `pedro` (inexistente) → **404**; `ana` con clave mala → **401**. El código distingue usuario inexistente de clave incorrecta. | `v6_fuerza`: misma respuesta `401` genérica en ambos casos |
| **V8.1.1 / V8.3.1** Autorización a nivel de objeto (BOLA) | Acceso a datos verificado en servidor confiable, por objeto | ❌ No cumple | Con el token de Ana (cuenta 1): `GET /api/cuentas/2/movimientos` devuelve los movimientos de Beto (`Nómina`, `Arriendo`…). API1:2023. | `api1_bola`: se valida que la cuenta sea del usuario; ajena/inexistente → `404` |
| **V8.2** Autorización a nivel de propiedad (asignación masiva) | El cliente no puede escribir campos privilegiados | ❌ No cumple | `PATCH /api/perfil {"rol":"admin","saldo":999999999}` con token de Ana → Ana queda `rol=admin, saldo=999999999`. `app.py:160` arma `UPDATE ... SET {campo}` con cualquier clave del JSON. API3:2023. | `api3_propiedades`: lista blanca `{nombre, correo}`; campo ajeno → `400` |
| **V8.2 / V14** Exposición de datos sensibles | El perfil no devuelve secretos | ❌ No cumple | `GET /api/perfil` devuelve `hash_clave` y el `documento` cifrado completos. | `api3_propiedades`: perfil sin hash; documento enmascarado `******3456` |
| **V9.1.1** Validación de firma del token | La firma del JWT se verifica antes de confiar en él | ❌ No cumple | `app.py:101` usa `jwt.decode(..., verify_signature: False)`. Token `alg:none` forjado para `admin` → `GET /api/perfil` responde **200**. Semgrep: `unverified-jwt-decode`. | `v9_jwt`: firma verificada |
| **V9.1.2** Lista blanca de algoritmos | Solo se acepta un algoritmo esperado | ❌ No cumple | Al no verificar firma, `alg:none` es aceptado. | `v9_jwt`: `algorithms=["HS256"]` (rechaza `none`) |
| **V9** Expiración / emisor / audiencia del token | Vida corta, `iss` y `aud` comprobados | ❌ No cumple | `emitir_token` solo pone `{"sub": usuario}`: sin `exp`, `iat`, `iss` ni `aud` (token eterno). | `v9_jwt`: `exp` ≤15 min, `iat`, `iss`, `aud` verificados |
| **V6.2 / Secretos** Secreto del token fuera del código | El secreto de firma no está incrustado ni es adivinable | ❌ No cumple | `JWT_SECRETO = "secreto"` en `app.py:91`. Semgrep: `jwt-python-hardcoded-secret`, `secreto-en-el-codigo`. | `v9_jwt`: secreto aleatorio ≥32 bytes desde el entorno |
| **V11** Cifrado autenticado / algoritmo aprobado | Datos en reposo con cifrado autenticado; ECB prohibido | ❌ No cumple | `cifrar()` usa **AES-ECB** (`app.py:75`): el mismo documento da siempre el mismo cifrado y no detecta manipulación. Semgrep: `aes-modo-ecb`. | `v11_cripto`: AES-GCM, nonce aleatorio, usuario como AAD |
| **V11** Gestión de llaves (sin llaves embebidas) | Las llaves criptográficas no están en el código | ❌ No cumple | `LLAVE_DATOS = b"billetera-ucp-llave-de-32-bytes!"` en `app.py:69`. Semgrep: `secreto-en-el-codigo`. | `v11_cripto`: llave de 32 bytes desde el entorno |
| **V4 / V2** Consumo de recursos / validación de entrada | El cliente no decide cuánto trabajo hace el servidor | ❌ No cumple | `?limite=999999` devuelve todas las filas; `?limite=-1` (en SQLite = sin límite) y `?limite=todo` provocan `500`. API4:2023. | `api4_recursos`: `limite` entero 1–100, inválido → `400` |
| **V13** Configuración / cabeceras de seguridad | Cabeceras y fuga de versión controladas | ⚠️ No cumple (bajo) | ZAP: falta `X-Content-Type-Options`, falta `Cross-Origin-Resource-Policy`, y el header `Server` filtra versión. | Fuera de las katas; ver TRIAGE.md (riesgo bajo) |
| **V12** Comunicación segura (TLS) | Tráfico cifrado en tránsito | ⬜ No aplica | Laboratorio local sobre HTTP en `127.0.0.1`; TLS lo termina el proxy en producción. | — |

## Resumen

- **Requisitos No cumple:** 16 (5 críticos de autorización/autenticación que **ninguna herramienta** detectó: BOLA, asignación masiva, JWT forjado, enumeración, fuerza bruta).
- **No aplica:** 1 (TLS, por ser laboratorio local).
- **Herramientas vs. revisión humana:** Semgrep vio MD5, ECB, secretos y la columna dinámica (patrón de código). ZAP vio solo cabeceras. **La autorización rota (BOLA/API3/API4) y la enumeración solo se encontraron a mano.**
- **Estado tras las katas:** `bash katas.sh` → **35/35 pruebas pasan**; la funcionalidad legítima (login, ver movimientos propios, editar nombre) se conserva.

## Fuentes

- [OWASP ASVS 5.0 — V6 Authentication](https://github.com/OWASP/ASVS/blob/master/5.0/en/0x15-V6-Authentication.md)
- [OWASP ASVS 5.0.0 (PDF, mayo 2025)](https://scotthelme.co.uk/content/files/2025/06/OWASP_Application_Security_Verification_Standard_5.0.0_en.pdf)
- [OWASP API Security Top 10:2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
