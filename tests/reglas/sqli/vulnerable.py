"""Fixture vulnerable: la regla sqli-string-building DEBE marcarlo.

Filtro opcional por precio maximo armado con += (el valor del usuario queda
dentro del SQL). Las reglas de fabrica del gate no ven este patron.
"""
from flask import Flask, request

app = Flask(__name__)


def db():
    ...


@app.get("/productos")
def buscar_productos():
    q = request.args.get("q", "")
    maximo = request.args.get("max", "")
    sql = "SELECT id, nombre, precio FROM productos WHERE visible = 1"
    if q:
        sql += " AND nombre LIKE '%" + q + "%'"
    if maximo:
        sql += " AND precio <= " + maximo
    return [dict(f) for f in db().execute(sql).fetchall()]
