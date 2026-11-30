# Prueba automatica de la regla (semgrep --test): ruleid = debe marcar, ok = no.
def busqueda_insegura(con, q, maximo):
    sql = "SELECT id, nombre, precio FROM productos WHERE visible = 1"
    if maximo:
        sql += " AND precio <= " + maximo
    # ruleid: sqli-string-building
    return con.execute(sql).fetchall()


def busqueda_fstring(con, q):
    # ruleid: sqli-string-building
    return con.execute(f"SELECT id FROM productos WHERE nombre = '{q}'").fetchall()


def busqueda_segura(con, q, maximo):
    sql = "SELECT id, nombre, precio FROM productos WHERE visible = 1 AND nombre LIKE ?"
    params = [f"%{q}%"]
    if maximo:
        sql += " AND precio <= ?"
        params.append(int(maximo))
    # ok: sqli-string-building
    return con.execute(sql, params).fetchall()
