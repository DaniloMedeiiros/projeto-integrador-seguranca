"""
Entrega 4 - Auditoria e correcao de vulnerabilidades
Aluno: Carlos Danilo Medeiros Cavalcante

VERSAO CORRIGIDA (DEPOIS DA AUDITORIA) - "Mural de Notas"
Mesmas telas e funcoes da versao vulneravel, com as falhas V01..V10 corrigidas.
Cada correcao esta marcada no codigo com [Cxx], ligada a falha Vxx do relatorio.
Nenhuma criptografia foi implementada por mim: hash de senha (scrypt) vem do
Werkzeug e a assinatura da sessao vem do Flask/itsdangerous.
"""
import os
import hmac
import time
import secrets
import logging
import sqlite3
import ipaddress
# subprocess usado so com lista de argumentos e entrada validada (ver C07)
import subprocess  # nosec B404
from flask import Flask, request, session, redirect, render_template_string, g, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
# [C05] chave vem de variavel de ambiente; se nao existir, gera uma aleatoria (32 bytes)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_bytes(32)
app.config.update(
    DEBUG=False,                                   # [C09] debug desligado
    SESSION_COOKIE_HTTPONLY=True,                  # [C09] JavaScript nao le o cookie
    SESSION_COOKIE_SAMESITE="Lax",                 # [C06] ajuda contra CSRF
    SESSION_COOKIE_SECURE=os.environ.get("HTTPS") == "1",  # True em producao (com HTTPS)
    PERMANENT_SESSION_LIFETIME=1800,               # sessao expira em 30 min
    MAX_CONTENT_LENGTH=64 * 1024,                  # limita o tamanho das requisicoes
)

BANCO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mural.db")

# [C08] registro de eventos de seguranca (OWASP A09)
log = logging.getLogger("seguranca")
if not log.handlers:
    _h = logging.FileHandler(os.path.join(os.path.dirname(os.path.abspath(__file__)), "seguranca.log"),
                             encoding="utf-8")
    _h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)

# [C08] limite de tentativas: 5 erros em 15 minutos bloqueiam usuario+IP
MAX_TENTATIVAS, JANELA = 5, 15 * 60
_falhas = {}

BASE = """<!doctype html><html><head><meta charset="utf-8"><title>Mural de Notas</title></head>
<body style="font-family:sans-serif;max-width:700px;margin:auto">
<h2>Mural de Notas (homologacao)</h2>
{% if session.get('usuario') %}<p>Ola, <b>{{ session['usuario'] }}</b> |
<form method="post" action="/logout" style="display:inline">
<input type="hidden" name="csrf" value="{{ csrf() }}"><button>sair</button></form></p>{% endif %}
{{ conteudo }}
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


def iniciar_banco():
    con = sqlite3.connect(BANCO)
    con.executescript("""
        DROP TABLE IF EXISTS usuarios; DROP TABLE IF EXISTS notas;
        CREATE TABLE usuarios (id INTEGER PRIMARY KEY, usuario TEXT UNIQUE NOT NULL, senha TEXT NOT NULL);
        CREATE TABLE notas (id INTEGER PRIMARY KEY, dono_id INTEGER NOT NULL REFERENCES usuarios(id),
                            titulo TEXT NOT NULL, texto TEXT NOT NULL);
    """)
    # [C02] scrypt com sal aleatorio (padrao do Werkzeug 3), em vez de MD5
    con.execute("INSERT INTO usuarios VALUES (1, 'alice', ?)", (generate_password_hash("alice-lab-2026"),))
    con.execute("INSERT INTO usuarios VALUES (2, 'bruno', ?)", (generate_password_hash("bruno-lab-2026"),))
    con.execute("INSERT INTO notas VALUES (1, 1, 'Lista', 'Revisar o relatorio da entrega.')")
    con.execute("INSERT INTO notas VALUES (2, 2, 'Privado', 'Nota PRIVADA do Bruno (ficticia).')")
    con.commit()
    con.close()


# ---------------------------------------------------------------- CSRF [C06]
def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf"] = csrf


@app.before_request
def conferir_csrf():
    if request.method == "POST":
        enviado = request.form.get("csrf", "")
        esperado = session.get("csrf", "")
        if not esperado or not hmac.compare_digest(enviado, esperado):
            log.warning("CSRF invalido ip=%s rota=%s", request.remote_addr, request.path)
            abort(403)


# ---------------------------------------------------------------- cabecalhos [C09]
@app.after_request
def cabecalhos(resp):
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store"
    return resp


def pagina(conteudo, **ctx):
    # [C03] sem |safe e sem Markup: o Jinja escapa todos os dados (autoescape).
    # So os MOLDES (textos fixos do codigo) sao juntados; dado do usuario nunca vira molde.
    return render_template_string(BASE.replace("{{ conteudo }}", conteudo), **ctx)


# ---------------------------------------------------------------- login
_HASH_FALSO = generate_password_hash("senha-falsa-so-para-gastar-tempo")


def bloqueado(chave):
    agora = time.time()
    _falhas[chave] = [t for t in _falhas.get(chave, []) if agora - t < JANELA]
    return len(_falhas[chave]) >= MAX_TENTATIVAS


@app.route("/login", methods=["GET", "POST"])
def login():
    erro = ""
    if request.method == "POST":
        u = request.form.get("usuario", "")[:30]
        s = request.form.get("senha", "")[:128]
        chave = f"{u}|{request.remote_addr}"
        if bloqueado(chave):
            log.warning("LOGIN BLOQUEADO usuario=%r ip=%s", u, request.remote_addr)
            return "Muitas tentativas. Tente de novo em 15 minutos.", 429
        # [C01] consulta parametrizada: o valor nunca vira parte do SQL
        linha = banco().execute("SELECT id, usuario, senha FROM usuarios WHERE usuario = ?", (u,)).fetchone()
        ok = check_password_hash(linha["senha"] if linha else _HASH_FALSO, s) and linha is not None
        if ok:
            session.clear()                      # evita fixacao de sessao
            session["uid"] = linha["id"]
            session["usuario"] = linha["usuario"]
            session.permanent = True
            _falhas.pop(chave, None)
            log.info("LOGIN OK usuario=%r ip=%s", u, request.remote_addr)
            return redirect("/")
        _falhas.setdefault(chave, []).append(time.time())
        log.warning("LOGIN FALHOU usuario=%r ip=%s", u, request.remote_addr)
        erro = "Usuario ou senha invalidos."
    return pagina("""<form method="post">
        <p>{{ erro }}</p><input type="hidden" name="csrf" value="{{ csrf() }}">
        Usuario <input name="usuario" maxlength="30"> Senha <input name="senha" type="password" maxlength="128">
        <button>Entrar</button></form>""", erro=erro)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect("/login")


# ---------------------------------------------------------------- notas
@app.route("/")
def inicio():
    if "uid" not in session:
        return redirect("/login")
    notas = banco().execute("SELECT * FROM notas WHERE dono_id = ?", (session["uid"],)).fetchall()
    return pagina("""
        <h3>Minhas notas</h3>
        {% for n in notas %}
          <div style="border:1px solid #ccc;padding:6px;margin:6px 0">
            <a href="/nota/{{ n['id'] }}">{{ n['titulo'] }}</a><br>{{ n['texto'] }}
          </div>
        {% endfor %}
        <form method="post" action="/nota">
          <input type="hidden" name="csrf" value="{{ csrf() }}">
          Titulo <input name="titulo" maxlength="100"><br><textarea name="texto" maxlength="2000"></textarea><br>
          <button>Salvar nota</button>
        </form>
        <p><a href="/diagnostico?host=127.0.0.1">Diagnostico de rede</a></p>""", notas=notas)


@app.route("/nota", methods=["POST"])
def nova_nota():
    if "uid" not in session:
        return redirect("/login")
    titulo = request.form.get("titulo", "").strip()[:100]
    texto = request.form.get("texto", "").strip()[:2000]
    if not titulo or not texto:
        return "Titulo e texto sao obrigatorios.", 400
    db = banco()
    db.execute("INSERT INTO notas (dono_id, titulo, texto) VALUES (?, ?, ?)", (session["uid"], titulo, texto))
    db.commit()
    return redirect("/")


@app.route("/nota/<int:nota_id>")
def ver_nota(nota_id):
    if "uid" not in session:
        return redirect("/login")
    # [C04] so encontra a nota se ela for do usuario logado
    n = banco().execute("SELECT * FROM notas WHERE id = ? AND dono_id = ?", (nota_id, session["uid"])).fetchone()
    if not n:
        log.warning("ACESSO NEGADO nota=%s uid=%s ip=%s", nota_id, session["uid"], request.remote_addr)
        return "Nota nao encontrada", 404          # 404 (e nao 403) para nao confirmar que existe
    return pagina("<h3>{{ n['titulo'] }}</h3><p>{{ n['texto'] }}</p>", n=n)


@app.route("/diagnostico")
def diagnostico():
    if "uid" not in session:
        return redirect("/login")
    # [C07] so aceita um endereco IP valido e nao usa shell
    try:
        ip = ipaddress.ip_address(request.args.get("host", "127.0.0.1"))
    except ValueError:
        log.warning("DIAGNOSTICO entrada invalida ip=%s", request.remote_addr)
        return "Endereco IP invalido.", 400
    flag = "-n" if os.name == "nt" else "-c"
    # IP ja validado acima, sem shell
    comando = ["ping", flag, "1", str(ip)]
    saida = subprocess.run(comando, shell=False, capture_output=True, text=True, timeout=15).stdout  # nosec B603
    return pagina("<h3>Resultado do ping</h3><pre>{{ saida }}</pre>", saida=saida)


if __name__ == "__main__":
    iniciar_banco()
    app.run(host="127.0.0.1", port=5001)   # [C09] sem debug; em producao usar gunicorn/waitress + HTTPS
