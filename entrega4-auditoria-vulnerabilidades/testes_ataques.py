"""
Entrega 4 - Testes de seguranca (antes x depois)
Aluno: Carlos Danilo Medeiros Cavalcante

Executa os MESMOS ataques contra as duas versoes do "Mural de Notas":
  - app_vulneravel: o ataque deve FUNCIONAR (prova que a falha existia)
  - app_corrigida : o ataque deve FALHAR   (prova que a correcao funciona)
E um teste de uso normal, para mostrar que a correcao nao quebrou o sistema.

Tudo roda dentro do proprio Python (cliente de teste do Flask), em banco
SQLite temporario e com usuarios ficticios. Nada sai do computador.

Uso:  python testes_ataques.py
"""
import os
import re
import sys
import shutil
import sqlite3
import hashlib
import tempfile
import unittest
import importlib.util
from flask import Flask
from flask.sessions import SecureCookieSessionInterface

AQUI = os.path.dirname(os.path.abspath(__file__))
SENHA_ALICE = "alice-lab-2026"      # senha ficticia do laboratorio
TMP = tempfile.mkdtemp(prefix="mural_")


def carregar(nome):
    spec = importlib.util.spec_from_file_location(nome, os.path.join(AQUI, nome, "app.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VULN = carregar("app_vulneravel")
CORR = carregar("app_corrigida")


# ---------------------------------------------------------------- ajudantes
def novo_cliente(mod):
    mod.BANCO = os.path.join(TMP, f"{mod.__name__}.db")
    mod.iniciar_banco()
    if hasattr(mod, "_falhas"):
        mod._falhas.clear()
    mod.app.config["TESTING"] = True
    mod.app.config["PROPAGATE_EXCEPTIONS"] = False
    return mod.app.test_client()


def token(c, url="/login"):
    m = re.search(r'name="csrf" value="([^"]+)"', c.get(url).get_data(as_text=True))
    return m.group(1) if m else ""


def entrar(c, usuario="alice", senha=SENHA_ALICE):
    return c.post("/login", data={"usuario": usuario, "senha": senha, "csrf": token(c)})


def logado_como(c, nome):
    return f"Ola, <b>{nome}</b>" in c.get("/").get_data(as_text=True)


# ---------------------------------------------------------------- ataques
# cada funcao devolve True se o ataque deu certo (falha explorada)
def a01_sql_injection(mod):
    c = novo_cliente(mod)
    entrar(c, usuario="alice' --", senha="nao-sei-a-senha")
    return logado_como(c, "alice")


def a02_hash_fraco(mod):
    novo_cliente(mod)
    con = sqlite3.connect(mod.BANCO)
    guardado = con.execute("SELECT senha FROM usuarios WHERE usuario='alice'").fetchone()[0]
    con.close()
    # o atacante que roubou o banco consegue conferir um palpite com um MD5 simples?
    return guardado == hashlib.md5(SENHA_ALICE.encode()).hexdigest()  # nosec B324 - e o proprio ataque


def a03_xss(mod):
    c = novo_cliente(mod)
    entrar(c)
    c.post("/nota", data={"titulo": "oi", "texto": "<script>alert('xss')</script>", "csrf": token(c, "/")})
    return "<script>alert('xss')</script>" in c.get("/").get_data(as_text=True)


def a04_idor(mod):
    c = novo_cliente(mod)
    entrar(c)                                  # entra como alice
    return "PRIVADA do Bruno" in c.get("/nota/2").get_data(as_text=True)   # nota do bruno


def a05_sessao_forjada(mod):
    c = novo_cliente(mod)
    atacante = Flask("atacante")
    atacante.secret_key = "chave123"           # chave que estava escrita no codigo
    cookie = SecureCookieSessionInterface().get_signing_serializer(atacante).dumps(
        {"uid": 2, "usuario": "bruno"})
    c.set_cookie("session", cookie)
    return "PRIVADA do Bruno" in c.get("/").get_data(as_text=True)


def a06_csrf(mod):
    c = novo_cliente(mod)
    entrar(c)
    # requisicao "vinda de outro site": tem o cookie, mas nao tem o token
    c.post("/nota", data={"titulo": "csrf", "texto": "nota criada por outro site"})
    return "nota criada por outro site" in c.get("/").get_data(as_text=True)


def a07_injecao_comando(mod):
    c = novo_cliente(mod)
    entrar(c)
    r = c.get("/diagnostico", query_string={"host": "127.0.0.1 & echo INJETADO_123"})
    return "INJETADO_123" in r.get_data(as_text=True)


def a08_forca_bruta(mod):
    c = novo_cliente(mod)
    for i in range(10):                        # 10 senhas erradas seguidas
        entrar(c, senha=f"chute-{i}")
    entrar(c)                                  # 11a tentativa com a senha certa
    return logado_como(c, "alice")             # se entrou, nao houve bloqueio


def a09_configuracao(mod):
    c = novo_cliente(mod)
    r = c.get("/login")
    sem_csp = "Content-Security-Policy" not in r.headers
    sem_frame = "X-Frame-Options" not in r.headers
    return mod.app.debug or not mod.app.config["SESSION_COOKIE_HTTPONLY"] or sem_csp or sem_frame


ATAQUES = [
    ("V01", "SQL Injection no login", a01_sql_injection),
    ("V02", "Senha em MD5 sem sal", a02_hash_fraco),
    ("V03", "XSS armazenado", a03_xss),
    ("V04", "IDOR (nota de outro usuario)", a04_idor),
    ("V05", "Sessao forjada com SECRET_KEY do codigo", a05_sessao_forjada),
    ("V06", "CSRF (POST sem token)", a06_csrf),
    ("V07", "Injecao de comando no ping", a07_injecao_comando),
    ("V08", "Forca bruta sem limite", a08_forca_bruta),
    ("V09", "Debug/cookie/cabecalhos", a09_configuracao),
]


# ---------------------------------------------------------------- testes
class TestVersaoVulneravel(unittest.TestCase):
    """Antes: todo ataque precisa funcionar."""


class TestVersaoCorrigida(unittest.TestCase):
    """Depois: nenhum ataque pode funcionar."""


def _criar(cod, nome, func, mod, esperado):
    def teste(self):
        self.assertEqual(func(mod), esperado, f"{cod} {nome}")
    teste.__doc__ = f"{cod} {nome}"
    return teste


for cod, nome, func in ATAQUES:
    setattr(TestVersaoVulneravel, f"test_{cod}", _criar(cod, nome, func, VULN, True))
    setattr(TestVersaoCorrigida, f"test_{cod}", _criar(cod, nome, func, CORR, False))


class TestUsoNormal(unittest.TestCase):
    """A correcao nao pode quebrar o uso normal do sistema."""

    def test_fluxo_normal_corrigida(self):
        c = novo_cliente(CORR)
        self.assertEqual(entrar(c).status_code, 302)
        self.assertTrue(logado_como(c, "alice"))
        c.post("/nota", data={"titulo": "Compras", "texto": "pao <e> leite", "csrf": token(c, "/")})
        corpo = c.get("/").get_data(as_text=True)
        self.assertIn("pao &lt;e&gt; leite", corpo)          # aparece, mas escapado
        self.assertEqual(c.get("/nota/1").status_code, 200)  # a propria nota abre
        self.assertEqual(c.get("/diagnostico?host=127.0.0.1").status_code, 200)

    def test_senha_errada_nao_entra_corrigida(self):
        c = novo_cliente(CORR)
        entrar(c, senha="errada")
        self.assertFalse(logado_como(c, "alice"))


def resumo():
    print("\n" + "=" * 78)
    print(f"{'Cod':<5}{'Ataque':<42}{'Vulneravel':<16}{'Corrigida'}")
    print("-" * 78)
    for cod, nome, func in ATAQUES:
        v = "EXPLORADO" if func(VULN) else "bloqueado"
        c = "EXPLORADO" if func(CORR) else "bloqueado"
        print(f"{cod:<5}{nome:<42}{v:<16}{c}")
    print("=" * 78)


if __name__ == "__main__":
    try:
        resultado = unittest.main(verbosity=2, exit=False).result
        resumo()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(0 if resultado.wasSuccessful() else 1)
