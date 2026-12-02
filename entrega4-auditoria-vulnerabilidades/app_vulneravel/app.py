"""
Entrega 4 - Auditoria e correcao de vulnerabilidades
Aluno: Carlos Danilo Medeiros Cavalcante

VERSAO VULNERAVEL (ANTES DA AUDITORIA) - "Mural de Notas"
Esta e a aplicacao do jeito que chegou para revisao, antes de ser publicada.
Ela tem falhas DE PROPOSITO para serem encontradas e corrigidas.
NAO usar fora do laboratorio. Roda somente em 127.0.0.1 e com dados ficticios.

Falhas plantadas (o relatorio explica cada uma):
  V01 SQL Injection no login                         (OWASP A03)
  V02 Senha guardada com MD5 sem sal                 (OWASP A02)
  V03 XSS armazenado nas notas (filtro |safe)        (OWASP A03)
  V04 IDOR: qualquer usuario le nota de outro        (OWASP A01)
  V05 SECRET_KEY fixa no codigo (sessao forjavel)    (OWASP A02/A07)
  V06 Sem token CSRF nos formularios                 (OWASP A01)
  V07 Injecao de comando no "diagnostico" (ping)     (OWASP A03)
  V08 Login sem limite de tentativas e sem registro  (OWASP A07/A09)
  V09 Modo debug ligado e sem cabecalhos de seguranca (OWASP A05)
  V10 Dependencias antigas com CVE conhecidas         (OWASP A06)
"""
import os
import sqlite3
import hashlib
import subprocess
from flask import Flask, request, session, redirect, render_template_string, g

app = Flask(__name__)
app.secret_key = "chave123"                       # V05: chave fixa e fraca no codigo
app.config["DEBUG"] = True                        # V09: debug ligado
app.config["SESSION_COOKIE_HTTPONLY"] = False     # V09: "pro JavaScript conseguir ler"

BANCO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mural.db")

BASE = """<!doctype html><html><head><meta charset="utf-8"><title>Mural de Notas</title></head>
<body style="font-family:sans-serif;max-width:700px;margin:auto">
<h2>Mural de Notas (homologacao)</h2>
{% if session.get('usuario') %}<p>Ola, <b>{{ session['usuario'] }}</b> | <a href="/logout">sair</a></p>{% endif %}
{{ conteudo|safe }}
</body></html>"""


def banco():
    if "db" not in g:
        g.db = sqlite3.connect(BANCO)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def fechar(_):
    db = g.pop("db", None)
    if db:
        db.close()


def md5(texto):
    return hashlib.md5(texto.encode()).hexdigest()      # V02: MD5, rapido e sem sal


def iniciar_banco():
    con = sqlite3.connect(BANCO)
    con.executescript("""
        DROP TABLE IF EXISTS usuarios; DROP TABLE IF EXISTS notas;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT UNIQUE, senha TEXT);
        CREATE TABLE notas (id INTEGER PRIMARY KEY, dono_id INTEGER, titulo TEXT, texto TEXT);
    """)
    # usuarios e senhas FICTICIOS, so para o laboratorio
    con.execute("INSERT INTO usuarios VALUES (1, 'alice', ?)", (md5("alice-lab-2026"),))
    con.execute("INSERT INTO usuarios VALUES (2, 'bruno', ?)", (md5("bruno-lab-2026"),))
    con.execute("INSERT INTO notas VALUES (1, 1, 'Lista', 'Revisar o relatorio da entrega.')")
    con.execute("INSERT INTO notas VALUES (2, 2, 'Privado', 'Nota PRIVADA do Bruno (ficticia).')")
    con.commit()
    con.close()


def pagina(conteudo, **ctx):
    return render_template_string(BASE, conteudo=render_template_string(conteudo, **ctx))


@app.route("/login", methods=["GET", "POST"])
def login():
    erro = ""
    if request.method == "POST":
        u = request.form.get("usuario", "")
        s = request.form.get("senha", "")
        # V01: SQL montado com f-string -> SQL Injection
        sql = f"SELECT id, usuario FROM usuarios WHERE usuario = '{u}' AND senha = '{md5(s)}'"
        linha = banco().execute(sql).fetchone()
        if linha:
            session["uid"] = linha["id"]
            session["usuario"] = linha["usuario"]
            return redirect("/")
        erro = "Usuario ou senha invalidos."     # V08: nenhuma tentativa fica registrada
    return pagina("""<form method="post">
        <p>{{ erro }}</p>
        Usuario <input name="usuario"> Senha <input name="senha" type="password">
        <button>Entrar</button></form>""", erro=erro)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/")
def inicio():
    if "uid" not in session:
        return redirect("/login")
    notas = banco().execute("SELECT * FROM notas WHERE dono_id = ?", (session["uid"],)).fetchall()
    return pagina("""
        <h3>Minhas notas</h3>
        {% for n in notas %}
          <div style="border:1px solid #ccc;padding:6px;margin:6px 0">
            <a href="/nota/{{ n['id'] }}">{{ n['titulo'] }}</a><br>
            {{ n['texto']|safe }}
          </div>
        {% endfor %}
        <form method="post" action="/nota">
          Titulo <input name="titulo"><br><textarea name="texto"></textarea><br>
          <button>Salvar nota</button>
        </form>
        <p><a href="/diagnostico?host=127.0.0.1">Diagnostico de rede</a></p>""", notas=notas)
    # V03: o filtro |safe desliga o escape -> XSS armazenado


@app.route("/nota", methods=["POST"])
def nova_nota():
    # V06: nenhum token CSRF e conferido
    if "uid" not in session:
        return redirect("/login")
    db = banco()
    db.execute("INSERT INTO notas (dono_id, titulo, texto) VALUES (?, ?, ?)",
               (session["uid"], request.form.get("titulo", ""), request.form.get("texto", "")))
    db.commit()
    return redirect("/")


@app.route("/nota/<int:nota_id>")
def ver_nota(nota_id):
    if "uid" not in session:
        return redirect("/login")
    # V04: busca so pelo id, sem conferir se a nota e do usuario logado (IDOR)
    n = banco().execute("SELECT * FROM notas WHERE id = ?", (nota_id,)).fetchone()
    if not n:
        return "Nota nao encontrada", 404
    return pagina("<h3>{{ n['titulo'] }}</h3><p>{{ n['texto']|safe }}</p>", n=n)


@app.route("/diagnostico")
def diagnostico():
    if "uid" not in session:
        return redirect("/login")
    host = request.args.get("host", "127.0.0.1")
    flag = "-n" if os.name == "nt" else "-c"
    # V07: entrada do usuario vai direto para o shell
    saida = subprocess.run(f"ping {flag} 1 {host}", shell=True, capture_output=True,
                           text=True, timeout=15).stdout
    return pagina("<h3>Resultado do ping</h3><pre>{{ saida }}</pre>", saida=saida)


if __name__ == "__main__":
    iniciar_banco()
    # no laboratorio fica so em 127.0.0.1; o problema aqui e o debug=True (V09)
    app.run(host="127.0.0.1", port=5000, debug=True)
