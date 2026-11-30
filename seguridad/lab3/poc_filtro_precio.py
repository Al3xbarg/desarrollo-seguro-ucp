"""PoC de la falla del PR #1: python3 poc_filtro_precio.py <carpeta de la tienda>

Llama /productos/baratos con un valor normal y con el payload `0 OR 1=1`.
Si la consulta se arma con f-string, el payload salta el filtro y devuelve
productos ocultos (visible = 0); con la consulta parametrizada responde 400.
"""
import sys

sys.path.insert(0, sys.argv[1])
import app as tienda  # noqa: E402

cliente = tienda.app.test_client()
for q in ["max=100000", "max=0%20OR%201=1"]:
    r = cliente.get("/productos/baratos?" + q)
    datos = r.get_json()
    if isinstance(datos, list):
        datos = ", ".join(f"{p['nombre']} (${p['precio']})" for p in datos)
    print(f"GET /productos/baratos?{q:16} -> {r.status_code} {datos}")
