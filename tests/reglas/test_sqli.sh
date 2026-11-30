#!/usr/bin/env bash
# Prueba de la regla sqli-string-building (Lab 3, amenaza T15 del Lab 1).
#   1) semgrep --test: los casos "ruleid" se marcan y los "ok" no.
#   2) fixtures: sin el control el PoC pasa el gate; con la regla, lo bloquea.
# Exit 0 = la regla pasa la prueba.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
REGLA=rules/python/sqli-string-building.yml
VULN=tests/reglas/sqli/vulnerable.py
SEGURO=tests/reglas/sqli/seguro.py

cuenta() { semgrep scan "$@" --metrics=off --json 2>/dev/null \
  | python3 -c "import sys,json; print(len(json.load(sys.stdin)['results']))"; }

echo "== 1) semgrep --test rules/ =="
semgrep --test --metrics=off rules/ 2>&1 | grep -E "passed|failed|missed" || exit 1

echo "== 2) fixtures =="
AG="$(dirname "$(readlink ~/.local/bin/auditgate 2>/dev/null || echo /x)")/python"
if [ -x "$AG" ]; then
  FABRICA="$("$AG" -c 'import auditgate,os;print(os.path.dirname(auditgate.__file__)+"/rules/python")')"
  sin=$(cuenta --config "$FABRICA" --config p/python --severity ERROR "$VULN")
  echo "  sin el control (reglas de fabrica del gate): vulnerable.py -> $sin hallazgo(s)"
fi
v=$(cuenta --config "$REGLA" "$VULN"); s=$(cuenta --config "$REGLA" "$SEGURO")
echo "  con la regla: vulnerable.py -> $v (se espera >= 1) | seguro.py -> $s (se espera 0)"

if [ "$v" -ge 1 ] && [ "$s" -eq 0 ]; then
  echo "OK: la regla marca el vulnerable y respeta el seguro."; exit 0
fi
echo "FALLA: la regla no cumple la prueba."; exit 1
