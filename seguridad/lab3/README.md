# Lab 3 · Gate de seguridad en el pipeline

**App:** Tienda UCP (`demos/sesion-2/02-tienda`) · **Gate:** Auditgate · **Repo:** [Al3xbarg/desarrollo-seguro-ucp](https://github.com/Al3xbarg/desarrollo-seguro-ucp)

## Entrega

| Pieza | Enlace |
|---|---|
| Workflow del gate | [`.github/workflows/auditgate.yml`](../../.github/workflows/auditgate.yml) |
| PR bloqueado y luego en verde | [PR #1 · Filtro de productos por precio maximo](https://github.com/Al3xbarg/desarrollo-seguro-ucp/pull/1) |
| Regla con fixtures y prueba | [PR #3 · Regla semgrep para sqli](https://github.com/Al3xbarg/desarrollo-seguro-ucp/pull/3) · [`rules/python/sqli-string-building.yml`](../../rules/python/sqli-string-building.yml) |

## 1. Gate instalado y requerido

- `auditgate init` generó `auditgate.yml` (versión de Auditgate fijada por SHA). Agente de triage: Groq (`openai/gpt-oss-120b`), llave en secretos del repo.
- Branch protection sobre `main`: check requerido **`auditgate / 🚦 Security Gate`**, aplicado también a administradores.
- Ajustes que hubo que hacer:
  - Las dos actions del `gate.yml` del curso estaban por tag (`@v4`, `@v7`). Como el control de pipeline revisa todos los workflows, se fijaron por SHA; si no, bloqueaba todos los PR.
  - Con `secrets: inherit` el workflow reutilizable (otra cuenta) no recibía la llave del agente. Se pasa explícita en `auditgate.yml` (PR #2).

Evidencias: branch protection sobre `main` (`00a-branch-protection-lista.png`) con `Security Gate` como check requerido (`00b-branch-protection-security-gate.png`), `01-workflow-auditgate.png` y `02-gate-verde-en-main.png`.

## 2. Un PR que el gate bloquea

La rama `feature/filtro-precio` agrega `GET /productos/baratos?max=` con el SQL armado con f-string. Es la amenaza **T15** del Lab 1 (inyección SQL en la búsqueda).

- `auditgate scan` local antes de subir: **2 hallazgos nuevos, exit 1** (`03-scan-local-bloquea.png`).
- En el PR: `🚦 Security Gate` y `🔍 SAST` en rojo, merge bloqueado (`04-pr-bloqueado.png`, `05-security-gate-falla.png`).
- PoC: `max=0 OR 1=1` salta el filtro y devuelve el producto oculto *Portátil de exhibición (precio interno)* (`09-poc-antes-despues.png`, script `poc_filtro_precio.py`).

## 3. Triage y corrección

- El agente comentó el PR: la SQLi nueva (app.py:97-99) como **TP, alcanzable, confianza alta**, con el fix de consulta parametrizada (`08-triage-ia-comentario.png`). Solo opina: no marca checks.
- Fix (`7f085c3`): `max` se valida como entero y la consulta usa `?`. El payload ahora responde 400.
- Gate local y del PR en verde, merge habilitado (`10-scan-local-tras-fix.png`, `11-security-gate-verde.png`, `12-pr-commits-falla-y-fix.png`).

## 4. Codify: la amenaza T15 como regla con prueba

**Patrón, no bug.** Las reglas de fábrica del gate ya detectan `execute(f"...")`, pero no el SQL que se arma por partes con `+=`, que es como se escriben los filtros opcionales de una búsqueda:

```python
sql = "SELECT ... WHERE visible = 1"
if maximo:
    sql += " AND precio <= " + maximo   # el dato del usuario entra al SQL
db().execute(sql)
```

La regla [`sqli-string-building`](../../rules/python/sqli-string-building.yml) marca cualquier SQL armado con datos (f-string, `+`, `%`, `.format()` o `+=` no literal) que termina en `execute`, `executemany` o `executescript`. Si el `+=` solo agrega texto fijo con `?`, no marca nada.

| Fixture | Reglas de fábrica (sin el control) | Con la regla |
|---|---|---|
| [`vulnerable.py`](../../tests/reglas/sqli/vulnerable.py) | 0 → el PoC pasa el gate | **1** → bloquea |
| [`seguro.py`](../../tests/reglas/sqli/seguro.py) | 0 | **0** → sin falso positivo |

- Prueba: `./tests/reglas/test_sqli.sh` (`06-prueba-regla.png`).
- En CI, el job *Rules + Tests + Pipeline integrity* corre `semgrep --test rules/` con los casos `ruleid`/`ok` de `rules/python/sqli-string-building.py`: `1/1 ✓ All tests passed` (`13-ci-prueba-regla.txt`, `13-ci-job-reglas.png`).
- `.semgrepignore` excluye `rules/` y `tests/`: son casos de prueba, no código de la app. Así la rama de la regla pasa su propio gate (`07-scan-rama-regla.png`).

**Trazabilidad:** amenaza T15 (Lab 1, STRIDE: Tampering, riesgo 9) → ASVS 5.0 V1.2, prevención de inyección con consultas parametrizadas → regla `sqli-string-building` + fixtures → check requerido `Security Gate`.

## 5. Reflexión

1. **Qué bloqueó el gate que una persona habría dejado pasar:** `precio <= {maximo}` parece inofensivo porque "es un número", pero `max=0 OR 1=1` mostraba un producto oculto. El gate lo frenó antes del merge, sin depender de que alguien lo viera en la revisión.
2. **¿El triage acertó?** Sí. Clasificó la SQLi nueva como verdadero positivo alcanzable y propuso el mismo fix que se aplicó. Aun así no decidió nada: el merge lo habilitó el gate determinista.
3. **Deuda vieja que el gate dejó pasar:** la SQLi original de `buscar_productos` (app.py:89-91), la inyección de comandos en reportes (app.py:138) y 132 vulnerabilidades previas de dependencias. El triage las listó, pero el gate no las bloqueó porque no son nuevas respecto al merge-base. Está bien: el gate impide que la deuda crezca sin frenar al equipo, y esa deuda se paga en sus propios PRs.
