# LAB1 · Modelo de amenazas — Tienda UCP

**Equipo:** [completar nombre del equipo]
**Integrantes:** [Integrante 1], [Integrante 2], [Integrante 3]
**Aplicación modelada:** Tienda UCP — API de tienda en línea (`demos/sesion-2/02-tienda`), Flask + SQLite.
**Herramienta:** OWASP Threat Dragon 2.3.0 · modelo en [`modelo.json`](modelo.json) · informe en [`informe.pdf`](informe.pdf).

> Alcance: un flujo de negocio completo **buscar producto → reseñar → checkout (con cupón y pasarela) → generar reporte**, modelado a fondo. Se deja fuera la administración del catálogo y la gestión de usuarios/roles (ver sección 4).

---

## 1. ¿En qué estamos trabajando? (DFD)

Diagrama de flujo de datos de la Tienda UCP (en Threat Dragon, diagrama *Tienda UCP: flujo principal*).

**Actores (externos):**
- **Cliente (navegador)** — usuarios `ana` y `beto`, autenticados con `Authorization: Bearer <token>`.
- **Pasarela de pagos (proveedor externo)** — servicio de terceros que confirma o rechaza el cobro.

**Procesos:**
- **API Tienda (Flask)** — búsqueda, reseñas, pedidos, checkout y reportes (`app.py`).
- **Generador de reportes (tar)** — empaqueta el CSV de ventas en un `.tgz` (`generar_reporte`).

**Almacenes:**
- **Base de datos (SQLite)** — tablas `productos`, `usuarios` (incluye `hash_clave`), `pedidos` (incluye `direccion`, dato personal), `resenas`, `cupones`.
- **Archivos de reportes (.tgz)** — en `/tmp/reportes`.

**Flujos de datos (protocolo · cifrado · red pública):**

| Flujo | Dato | Protocolo | Cifrado | Red pública |
|---|---|---|---|---|
| Cliente → API | Peticiones HTTP (búsqueda, reseñas, checkout) | HTTPS (objetivo) | Sí (objetivo) | Sí |
| API → Cliente | HTML de reseñas / JSON | HTTPS (objetivo) | Sí (objetivo) | Sí |
| API → Base de datos | Consultas SQL | SQLite local | No | No |
| API → Pasarela | Cobro (usuario, monto) | HTTPS | Sí | Sí |
| Pasarela → API | Respuesta o timeout | HTTPS | Sí | Sí |
| API → Generador de reportes | Nombre del reporte | Llamada local | No | No |
| Generador → Archivos | Escribe el `.tgz` | Sistema de archivos | No | No |

**Límites de confianza (donde cambia el nivel de confianza):**
1. **Internet | servidor** — entre el cliente (no confiable) y la API. Todo lo que cruza aquí es entrada no confiable.
2. **Servidor | proveedor externo** — entre la API y la pasarela de pagos; dependemos de un tercero que puede fallar o tardar.

> Regla práctica: toda amenaza interesante cruza un límite de confianza. Las entradas del cliente (`q`, `texto`, `items`, `cupon`, `nombre`) y la respuesta de la pasarela son los puntos calientes.

---

## 2. ¿Qué puede salir mal? (STRIDE por elemento)

16 amenazas, las **6 letras de STRIDE**, ligadas a elementos concretos y a la falla real del código. Riesgo = **Impacto (1–3) × Probabilidad (1–3)**; Severidad en Threat Dragon: 7–9 High, 4–6 Medium, 1–3 Low.

| ID | Elemento | STRIDE | Amenaza | I | P | Riesgo | Sev. |
|---|---|---|---|---|---|---|---|
| T1 | API Tienda | **E** | A01 · IDOR: leer el pedido de otro cliente (`ver_pedido`) | 3 | 3 | **9** | High |
| T2 | API Tienda | **T** | A06 · El cliente decide el precio y la cantidad (`checkout`) · *lógica de negocio* | 3 | 3 | **9** | High |
| T15 | API → BD | **T** | A05 · Inyección SQL en la búsqueda (`buscar_productos`) | 3 | 3 | **9** | High |
| T9 | Generador de reportes | **E** | A05 · Inyección de comandos en el nombre (`generar_reporte`, `shell=True`) | 3 | 3 | **9** | High |
| T3 | API Tienda | **T** | A06 · Cupón de un solo uso reutilizable y transferible · *lógica de negocio* | 2 | 3 | **6** | Medium |
| T4 | API Tienda | **I** | A02 · CORS refleja cualquier origen con credenciales (`cabeceras`) | 3 | 2 | **6** | Medium |
| T5 | API Tienda | **I** | A02/A10 · Errores con traza y modo depuración (`debug`) | 3 | 2 | **6** | Medium |
| T11 | Base de datos | **I** | Datos personales (`direccion`) y hashes expuestos | 3 | 2 | **6** | Medium |
| T14 | API → Cliente | **T** | A05 · XSS almacenado en las reseñas (`ver_resenas`) | 2 | 3 | **6** | Medium |
| T16 | Pasarela → API | **T** | A10 · Falla abierta si la pasarela no responde (`checkout`) · *lógica de negocio* | 3 | 2 | **6** | Medium |
| T6 | API Tienda | **R** | A09 · Sin registro de eventos de seguridad | 2 | 2 | **4** | Medium |
| T7 | API Tienda | **D** | Fuerza bruta y abuso sin límites de solicitudes | 2 | 2 | **4** | Medium |
| T8 | API Tienda | **S** | Tokens estáticos sin expiración ni revocación | 2 | 2 | **4** | Medium |
| T10 | Generador de reportes | **T** | Path traversal al escribir fuera de `/tmp/reportes` | 2 | 2 | **4** | Medium |
| T13 | Cliente → API | **I** | Tráfico interceptable o degradable a HTTP | 2 | 2 | **4** | Medium |
| T12 | Archivos de reportes | **I** | Reportes de ventas legibles por cualquiera en el servidor | 1 | 2 | **2** | Low |

Cobertura: **S** T8 · **T** T2, T3, T14, T15, T16, T10 · **R** T6 · **I** T4, T5, T11, T12, T13 · **D** T7 · **E** T1, T9.
Lógica de negocio (que ninguna herramienta automática encontraría): **T2** (precio del lado del cliente), **T3** (cupón reutilizable) y **T16** (falla abierta en el pago).

---

## 3. ¿Qué vamos a hacer al respecto? (top 5 + requisitos ASVS)

Las **5 amenazas de mayor riesgo**. Los cuatro riesgos 9 entran directo; como quinto, entre los empates en 6 se prioriza la **falla abierta del pago** por ser lógica de negocio con impacto financiero directo y tener prueba automatizable.

| ID | Amenaza | STRIDE | I × P | Requisito de seguridad (verificable) | ASVS 5.0 | Cómo lo verificamos |
|---|---|---|---|---|---|---|
| T1 | IDOR: leer el pedido de otro cliente | E | 3×3 = 9 | Toda consulta a `pedidos` filtra por el usuario autenticado (`WHERE id = ? AND usuario = ?`); un pedido ajeno responde **404**, no 403 | **V8** autorización | Prueba `a01_acceso`: `beto` pide el pedido de `ana` → 404. Revisión de código del endpoint |
| T15 | Inyección SQL en la búsqueda | T | 3×3 = 9 | Todas las consultas usan parámetros (`?` + tupla); `q` nunca se concatena. El payload `' OR '1'='1` no altera el resultado ni revela filas ocultas | **V1** codificación y sanitización | Prueba `a05_sql` + regla Semgrep de SQLi (sesión 3) |
| T2 | El cliente decide el precio y la cantidad | T (negocio) | 3×3 = 9 | El servidor recalcula el total desde la BD por `producto_id` (solo `visible = 1`); ignora `precio` del cliente; `cantidad` entera 1–10 | **V2** validación y lógica de negocio | Prueba `a06_diseno`: checkout con `precio:1` → total real de la BD |
| T9 | Inyección de comandos en el nombre del reporte | E | 3×3 = 9 | El nombre se valida con lista blanca `^[A-Za-z0-9_-]{1,40}$` y se empaqueta con `tarfile`, **sin** `shell=True` | **V1** / **V5** archivos | Prueba `a05_comandos`: `{"nombre":"x; id #"}` no ejecuta comandos ni crea archivos fuera |
| T16 | Falla abierta: pedido «pagado» si la pasarela no responde | T (negocio) | 3×2 = 6 | Si el cobro no se confirma, el pedido **no** queda `pagado` (rollback → `rechazado`/pendiente) y la API responde **503** | **V16** manejo de errores | Prueba `a10_excepciones` con `PASARELA=caida`: el pedido no queda pagado |

Cada requisito dice **qué** debe cumplir el sistema y se puede probar (no «mejorar la seguridad»). Estas filas son la **sección 2 del proyecto integrador** ([`proyecto/PLANTILLA.md`](../../proyecto/PLANTILLA.md)): entregable 1 adelantado.

---

## 4. ¿Hicimos un buen trabajo?

**¿Qué quedó fuera del modelo y por qué?** Quedaron fuera la **administración del catálogo** (alta/edición de productos por el rol `admin`) y la **gestión de usuarios y roles** (no hay endpoints de login/registro en esta versión; los tokens están precargados). Se acotó a un flujo de negocio completo —comprar y reportar— porque un flujo modelado a fondo rinde más que todo el sistema en superficie; esos dos frentes se retomarán al modelar autenticación en la sesión 3.

**¿Qué amenaza nos sorprendió?** La **falla abierta del pago (T16)**: el `except Exception` deja el pedido como `pagado` «para no perder la venta», de modo que un simple *timeout* de la pasarela entrega producto sin cobrar. Es un bug de lógica que se lee como una buena intención en el código y que ningún escáner marca; solo aparece al preguntarse «¿qué pasa si el tercero no responde?».
