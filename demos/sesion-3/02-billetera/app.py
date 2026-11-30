"""Billetera UCP: API de una billetera digital. VERSIÓN CORREGIDA (katas resueltas).

Cada sección marcada con «KATA» tenía una falla real de autenticación, de APIs
(OWASP API Security Top 10:2023) o de criptografía. Los controles se construyeron
sin romper la funcionalidad: las pruebas de tests/ verifican ambas cosas.
Ejecutar:  bash katas.sh        (o  bash katas.sh v6_claves)

Usuarios de prueba (POST /api/login):
  ana / Cafetal-de-Risaralda-2026      beto / Nevado-del-Ruiz-5321m
"""
import base64
import datetime as dt
import os
import secrets
import sqlite3
import time

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import Flask, g, jsonify, request

import datos

app = Flask(__name__)
app.json.ensure_ascii = False
DB = os.environ.get("DB_PATH", "/tmp/billetera.db")


def db():
    if "db" not in g:
        if not os.path.exists(DB):
            datos.crear(DB, hashear, cifrar)
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def cerrar(_):
    con = g.pop("db", None)
    if con:
        con.close()


@app.get("/salud")
def salud():
    return jsonify(estado="ok")


# ---------------------------------------------------------------------------
# KATA V6 · Almacenamiento de contraseñas  [CORREGIDA]
# Argon2id (lento, con sal propia por hash). Dos usuarios con la misma clave ya
# no comparten hash, y una política mínima rechaza claves débiles o comunes.
# ---------------------------------------------------------------------------
_ph = PasswordHasher()
# Hash de referencia para gastar el mismo tiempo cuando el usuario no existe
# (evita la enumeración por tiempo de respuesta).
_HASH_DUMMY = _ph.hash("tiempo-constante-anti-enumeracion")


def hashear(clave):
    return _ph.hash(clave)


def verificar_clave(hash_guardado, clave):
    try:
        return _ph.verify(hash_guardado, clave)
    except Argon2Error:
        return False


def _cargar_comunes():
    ruta = os.path.join(os.path.dirname(os.path.abspath(__file__)), "claves_comunes.txt")
    comunes = set()
    try:
        with open(ruta, encoding="utf-8") as f:
            for linea in f:
                linea = linea.strip()
                if linea and not linea.startswith("#"):
                    comunes.add(linea.lower())
    except OSError:
        pass
    return comunes


CLAVES_COMUNES = _cargar_comunes()


def clave_valida(clave):
    """ASVS V6: longitud mínima 12, sin tope bajo, sin exigir símbolos, y que no
    esté en la lista de contraseñas comunes/filtradas."""
    if len(clave) < 12:
        return False
    if clave.strip().lower() in CLAVES_COMUNES:
        return False
    return True


# ---------------------------------------------------------------------------
# KATA V11 · Criptografía de datos en reposo  [CORREGIDA]
# AES-GCM: cifrado autenticado con nonce aleatorio por mensaje y el usuario como
# dato asociado (AAD). El mismo documento produce cifrados distintos, se detecta
# cualquier manipulación y la llave viene del entorno, no del código.
# ---------------------------------------------------------------------------
_llave_hex = os.environ.get("LLAVE_DATOS_HEX")
LLAVE_DATOS = bytes.fromhex(_llave_hex) if _llave_hex else secrets.token_bytes(32)


def cifrar(texto, usuario):
    nonce = secrets.token_bytes(12)
    ct = AESGCM(LLAVE_DATOS).encrypt(nonce, texto.encode(), usuario.encode())
    return base64.b64encode(nonce + ct).decode()


def descifrar(blob, usuario):
    bruto = base64.b64decode(blob)
    nonce, ct = bruto[:12], bruto[12:]
    return AESGCM(LLAVE_DATOS).decrypt(nonce, ct, usuario.encode()).decode()


# ---------------------------------------------------------------------------
# KATA V9 · Tokens JWT  [CORREGIDA]
# Secreto aleatorio de >=32 bytes leído del entorno, firma verificada, algoritmo
# fijo (HS256), expiración corta (15 min), con emisor y audiencia comprobados.
# ---------------------------------------------------------------------------
JWT_SECRETO = os.environ.get("JWT_SECRETO") or secrets.token_hex(32)
JWT_EMISOR = os.environ.get("JWT_EMISOR", "billetera-ucp")
JWT_AUDIENCIA = os.environ.get("JWT_AUDIENCIA", "billetera-ucp-clientes")
JWT_VIDA_SEG = 900  # 15 minutos


def emitir_token(usuario):
    ahora = int(time.time())
    return jwt.encode(
        {"sub": usuario, "iss": JWT_EMISOR, "aud": JWT_AUDIENCIA,
         "iat": ahora, "exp": ahora + JWT_VIDA_SEG},
        JWT_SECRETO, algorithm="HS256",
    )


def usuario_actual():
    token = request.headers.get("Authorization", "").removeprefix("Bearer ")
    try:
        datos_token = jwt.decode(
            token, JWT_SECRETO, algorithms=["HS256"],
            audience=JWT_AUDIENCIA, issuer=JWT_EMISOR,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.PyJWTError:
        return None
    return datos_token.get("sub")


@app.post("/api/registro")
def registro():
    d = request.get_json(silent=True) or {}
    usuario, clave, documento = d.get("usuario", ""), d.get("clave", ""), d.get("documento", "")
    if not usuario or not clave:
        return jsonify(error="usuario y clave son obligatorios"), 400
    if not clave_valida(clave):
        return jsonify(error="la clave debe tener al menos 12 caracteres y no ser una clave común"), 400
    if db().execute("SELECT 1 FROM usuarios WHERE usuario = ?", (usuario,)).fetchone():
        return jsonify(error="el usuario ya existe"), 409
    db().execute("INSERT INTO usuarios VALUES (?, ?, ?, 'cliente', ?, ?, 0)",
                 (usuario, d.get("nombre", usuario), d.get("correo", ""), hashear(clave), cifrar(documento, usuario)))
    db().commit()
    return jsonify(estado="creado"), 201


# ---------------------------------------------------------------------------
# KATA V6 · Fuerza bruta y enumeración de usuarios  [CORREGIDA]
# Misma respuesta genérica exista o no el usuario (sin enumeración), y bloqueo
# temporal por usuario tras 5 intentos fallidos. Un acierto reinicia el contador.
# ---------------------------------------------------------------------------
MAX_FALLOS = 5
BLOQUEO_SEG = 300
_fallos = {}  # usuario -> [conteo, bloqueado_hasta]


@app.post("/api/login")
def login():
    d = request.get_json(silent=True) or {}
    usuario, clave = d.get("usuario", ""), d.get("clave", "")
    ahora = time.time()
    estado = _fallos.get(usuario, [0, 0.0])

    if estado[1] > ahora:
        return jsonify(error="demasiados intentos fallidos; espere unos minutos"), 429

    fila = db().execute("SELECT hash_clave FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    if fila:
        ok = verificar_clave(fila["hash_clave"], clave)
    else:
        verificar_clave(_HASH_DUMMY, clave)  # tiempo constante
        ok = False

    if not ok:
        estado[0] += 1
        if estado[0] >= MAX_FALLOS:
            estado[1] = ahora + BLOQUEO_SEG
        _fallos[usuario] = estado
        return jsonify(error="usuario o clave incorrectos"), 401

    _fallos.pop(usuario, None)  # un acierto reinicia el contador
    return jsonify(token=emitir_token(usuario))


# ---------------------------------------------------------------------------
# KATA API3 · Autorización a nivel de propiedad  [CORREGIDA]
# El perfil solo expone campos seguros (nunca el hash) y enmascara el documento.
# La actualización usa lista blanca: cualquier campo fuera de ella → 400, de modo
# que «rol» y «saldo» no se pueden escribir desde la petición (asignación masiva).
# ---------------------------------------------------------------------------
CAMPOS_PUBLICOS = ("usuario", "nombre", "correo", "rol", "saldo")
CAMPOS_EDITABLES = {"nombre", "correo"}


def _perfil_publico(fila):
    datos_fila = {c: fila[c] for c in CAMPOS_PUBLICOS}
    try:
        doc = descifrar(fila["documento"], fila["usuario"])
        datos_fila["documento"] = "*" * max(0, len(doc) - 4) + doc[-4:]
    except Exception:
        datos_fila["documento"] = None
    return datos_fila


@app.get("/api/perfil")
def ver_perfil():
    usuario = usuario_actual()
    if not usuario:
        return jsonify(error="no autenticado"), 401
    fila = db().execute("SELECT * FROM usuarios WHERE usuario = ?", (usuario,)).fetchone()
    if not fila:
        return jsonify(error="no encontrado"), 404
    return jsonify(_perfil_publico(fila))


@app.patch("/api/perfil")
def editar_perfil():
    usuario = usuario_actual()
    if not usuario:
        return jsonify(error="no autenticado"), 401
    cambios = request.get_json(silent=True) or {}
    if not set(cambios).issubset(CAMPOS_EDITABLES):
        return jsonify(error="campo no permitido"), 400
    for campo, valor in cambios.items():
        db().execute(f"UPDATE usuarios SET {campo} = ? WHERE usuario = ?", (valor, usuario))
    db().commit()
    return ver_perfil()


# ---------------------------------------------------------------------------
# KATA API1 · Autorización a nivel de objeto (BOLA)  [CORREGIDA]
# KATA API4 · Consumo de recursos sin restricción  [CORREGIDA]
# Solo se devuelven los movimientos de una cuenta propia (una cuenta ajena o
# inexistente responde 404), y «limite» se valida: entero entre 1 y 100, o 400.
# ---------------------------------------------------------------------------
LIMITE_MAX = 100
LIMITE_DEFECTO = 20


@app.get("/api/cuentas/<int:cid>/movimientos")
def movimientos(cid):
    usuario = usuario_actual()
    if not usuario:
        return jsonify(error="no autenticado"), 401

    dueno = db().execute("SELECT usuario FROM cuentas WHERE id = ?", (cid,)).fetchone()
    if not dueno or dueno["usuario"] != usuario:
        return jsonify(error="cuenta no encontrada"), 404

    bruto = request.args.get("limite", str(LIMITE_DEFECTO))
    try:
        limite = int(bruto)
    except ValueError:
        return jsonify(error="limite inválido"), 400
    if limite < 1 or limite > LIMITE_MAX:
        return jsonify(error=f"limite debe estar entre 1 y {LIMITE_MAX}"), 400

    filas = db().execute(
        "SELECT id, valor, concepto FROM movimientos WHERE cuenta_id = ? ORDER BY id DESC LIMIT ?", (cid, limite)
    ).fetchall()
    return jsonify([dict(f) for f in filas])


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=os.environ.get("DEBUG", "0") == "1")
