"""
appsec-lab — API de notas com falhas propositais (OWASP Top 10).

ATENÇÃO: este app é VULNERÁVEL DE PROPÓSITO, para estudo.
Rode só na sua máquina (127.0.0.1). Nunca exponha na internet.
"""
import sqlite3
from functools import wraps

from flask import Flask, g, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

DB_PATH = "lab.db"

app = Flask(__name__)
app.secret_key = "troque-isto-em-producao"  # (vamos falar disso em outra falha)


# ---------------------------------------------------------------- banco
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Recria o banco com 2 usuários fictícios e algumas notas."""
    db = sqlite3.connect(DB_PATH)
    db.executescript(
        """
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS notes;
        CREATE TABLE users (
            id       INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role     TEXT NOT NULL DEFAULT 'user'
        );
        CREATE TABLE notes (
            id       INTEGER PRIMARY KEY,
            owner_id INTEGER NOT NULL REFERENCES users(id),
            title    TEXT NOT NULL,
            content  TEXT NOT NULL
        );
        """
    )
    users = [("alice", "alice123"), ("bob", "bob123")]
    for name, pwd in users:
        db.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (name, generate_password_hash(pwd)),
        )
    notes = [
        (1, "Lista de compras", "pão, café, leite"),
        (1, "Ideias", "estudar para a BSCP"),
        (2, "Segredo do Bob", "a senha do wifi é bob-wifi-2026"),
    ]
    db.executemany(
        "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)", notes
    )
    db.commit()
    db.close()


# ---------------------------------------------------------------- autenticação
def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return jsonify(error="faça login primeiro"), 401
        return view(*args, **kwargs)

    return wrapper


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    user = get_db().execute(
        "SELECT * FROM users WHERE username = ?", (data.get("username"),)
    ).fetchone()
    if user is None or not check_password_hash(user["password"], data.get("password", "")):
        return jsonify(error="usuário ou senha inválidos"), 401
    session["user_id"] = user["id"]
    return jsonify(message=f"bem-vindo, {user['username']}", user_id=user["id"])


@app.post("/logout")
def logout():
    session.clear()
    return jsonify(message="até logo")


# ---------------------------------------------------------------- notas
@app.get("/notes")
@login_required
def list_notes():
    """Lista só as notas do usuário logado. (Esta rota está CORRETA.)"""
    rows = get_db().execute(
        "SELECT id, title FROM notes WHERE owner_id = ?", (session["user_id"],)
    ).fetchall()
    return jsonify([dict(r) for r in rows])


# FALHA 2 — SQL Injection (OWASP A03: Injection) — CORRIGIDA
# Correção 1: consulta parametrizada (?). O banco recebe o comando e os dados
#   SEPARADOS, então aspas, OR e -- no termo são só texto, nunca código SQL.
#   Os % do LIKE vão no VALOR do parâmetro, não grudados no comando.
# Correção 2: erro genérico para o usuário; o detalhe vai só para o log do servidor.
@app.get("/notes/search")
@login_required
def search_notes():
    termo = request.args.get("q", "")
    try:
        rows = get_db().execute(
            "SELECT id, title FROM notes WHERE owner_id = ? AND title LIKE ?",
            (session["user_id"], f"%{termo}%"),
        ).fetchall()
    except sqlite3.Error:
        app.logger.exception("erro na busca de notas")
        return jsonify(error="erro interno"), 500
    return jsonify([dict(r) for r in rows])


@app.post("/notes")
@login_required
def create_note():
    data = request.get_json(silent=True) or {}
    db = get_db()
    cur = db.execute(
        "INSERT INTO notes (owner_id, title, content) VALUES (?, ?, ?)",
        (session["user_id"], data.get("title", ""), data.get("content", "")),
    )
    db.commit()
    return jsonify(id=cur.lastrowid), 201


# FALHA 1 — IDOR (OWASP A01: Broken Access Control) — CORRIGIDA
# Correção: a consulta filtra também pelo dono (owner_id = usuário da SESSÃO).
# O id do usuário vem sempre da sessão (assinada pelo servidor), nunca da URL/corpo.
# Nota de outra pessoa responde 404 (e não 403) para não revelar que o id existe
# — assim o atacante não consegue enumerar quais notas existem.
@app.get("/notes/<int:note_id>")
@login_required
def get_note(note_id):
    note = get_db().execute(
        "SELECT * FROM notes WHERE id = ? AND owner_id = ?",
        (note_id, session["user_id"]),
    ).fetchone()
    if note is None:
        return jsonify(error="nota não encontrada"), 404
    return jsonify(dict(note))


@app.put("/notes/<int:note_id>")
@login_required
def update_note(note_id):
    data = request.get_json(silent=True) or {}
    db = get_db()
    cur = db.execute(
        "UPDATE notes SET title = ?, content = ? WHERE id = ? AND owner_id = ?",
        (data.get("title", ""), data.get("content", ""), note_id, session["user_id"]),
    )
    db.commit()
    if cur.rowcount == 0:  # nenhuma linha alterada: não existe OU não é sua
        return jsonify(error="nota não encontrada"), 404
    return jsonify(message="nota atualizada")


if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=False)
