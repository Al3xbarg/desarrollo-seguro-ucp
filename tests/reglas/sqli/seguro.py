"""Fixture seguro: la regla sqli-string-building NO debe marcarlo.

Mismo filtro opcional, pero el SQL solo crece con texto fijo y placeholders;
los valores del usuario viajan como parametros.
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
    params = []
    if q:
        sql += " AND nombre LIKE ?"
        params.append(f"%{q}%")
    if maximo:
        sql += " AND precio <= ?"
        params.append(int(maximo))
    return [dict(f) for f in db().execute(sql, params).fetchall()]
