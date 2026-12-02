"""
Entrega 3 - Varredura de portas e servicos
Disciplina: Seguranca da Informacao (UNIT)
Aluno: Carlos Danilo Medeiros Cavalcante

Laboratorio local que simula um "servidor de homologacao".
TODOS os servicos escutam somente em 127.0.0.1 (nada fica visivel na rede).
Nao ha dados reais nem credenciais reais: tudo e ficticio.

Modos:
  python laboratorio.py inseguro     -> como o servidor foi "entregue" (antes)
  python laboratorio.py endurecido   -> depois de reduzir a superficie de ataque

Servicos no modo inseguro:
  2121/tcp FTP com login anonimo (protocolo sem criptografia)
  2222/tcp SSH aceitando senha e chave, com algoritmos antigos habilitados
  8000/tcp HTTP com listagem de diretorio (esqueceram um "servidor de arquivos")
  8080/tcp HTTP da aplicacao em homologacao

Servicos no modo endurecido:
  2222/tcp SSH so com chave publica e algoritmos modernos
  8080/tcp HTTP da aplicacao (com cabecalhos de seguranca)

Bibliotecas usadas: paramiko (SSH), pyftpdlib (FTP) e http.server (padrao do Python).
"""
import os
import sys
import socket
import threading
import functools
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler, BaseHTTPRequestHandler

import paramiko

HOST = "127.0.0.1"   # escopo: somente a interface de loopback
PASTA = os.path.dirname(os.path.abspath(__file__))
PASTA_LAB = os.path.join(PASTA, "lab_arquivos")          # gerada na hora, nao vai pro GitHub
CHAVE_SERVIDOR = os.path.join(PASTA_LAB, "host_rsa.key")
CHAVE_CLIENTE = os.path.join(PASTA_LAB, "cliente_rsa.key")


# ---------------------------------------------------------------- preparacao
def preparar_pasta():
    """Cria a pasta do laboratorio, as chaves e um arquivo FICTICIO 'esquecido'."""
    publica = os.path.join(PASTA_LAB, "publico")
    os.makedirs(publica, exist_ok=True)
    with open(os.path.join(publica, "backup_config.txt"), "w", encoding="utf-8") as f:
        f.write("# ARQUIVO FICTICIO DE LABORATORIO - nenhum dado real\n"
                "DB_HOST=127.0.0.1\nDB_USUARIO=app_homologacao\n"
                "DB_SENHA=senha_ficticia_de_laboratorio\n")
    with open(os.path.join(publica, "leia-me.txt"), "w", encoding="utf-8") as f:
        f.write("Pasta de troca de arquivos da equipe (laboratorio).\n")
    # chaves geradas pela propria biblioteca (RSA 3072 bits)
    for caminho in (CHAVE_SERVIDOR, CHAVE_CLIENTE):
        if not os.path.exists(caminho):
            paramiko.RSAKey.generate(3072).write_private_key_file(caminho)
    return publica


# ---------------------------------------------------------------- SSH
# Algoritmos que desligamos no modo endurecido (antigos/fracos).
ALGORITMOS_FRACOS = {
    "ciphers": ["aes128-cbc", "aes192-cbc", "aes256-cbc", "3des-cbc"],
    "macs": ["hmac-sha1", "hmac-md5", "hmac-sha1-96", "hmac-md5-96"],
    "kex": ["diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1"],
    "keys": ["ssh-rsa", "ssh-dss"],          # ssh-rsa = assinatura com SHA-1
    "pubkeys": ["ssh-rsa", "ssh-dss"],
}


class ServidorSSH(paramiko.ServerInterface):
    """Servidor SSH de laboratorio. Nao abre shell: so autentica e fecha."""

    def __init__(self, aceita_senha: bool, chave_autorizada):
        self.aceita_senha = aceita_senha
        self.chave_autorizada = chave_autorizada
        self.tentativas = 0

    def get_allowed_auths(self, username):
        return "publickey,password" if self.aceita_senha else "publickey"

    def check_auth_password(self, username, password):
        # Mesmo no modo inseguro nenhuma senha e aceita: o objetivo e so mostrar
        # que o metodo "password" esta ANUNCIADO (e portanto sujeito a forca bruta).
        self.tentativas += 1
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.tentativas += 1
        if key.get_fingerprint() == self.chave_autorizada.get_fingerprint():
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        channel.sendall(b"laboratorio: autenticado com sucesso\n")
        channel.send_exit_status(0)
        return True


def atender_ssh(cliente, endurecido, chave_host, chave_autorizada):
    try:
        if endurecido:
            t = paramiko.Transport(cliente, disabled_algorithms=ALGORITMOS_FRACOS)
            t.local_version = "SSH-2.0-Servidor"      # nao divulga produto/versao
        else:
            t = paramiko.Transport(cliente)            # padrao: aceita tambem algoritmos antigos
        t.add_server_key(chave_host)
        t.auth_timeout = 20
        t.start_server(server=ServidorSSH(not endurecido, chave_autorizada))
        canal = t.accept(30)
        if canal is not None:
            canal.event = threading.Event()
            canal.event.wait(2)
            canal.close()
        t.close()
    except Exception:
        # varreduras (nmap) abrem e fecham conexoes de qualquer jeito; ignoramos
        pass


def servico_ssh(endurecido):
    chave_host = paramiko.RSAKey(filename=CHAVE_SERVIDOR)
    chave_autorizada = paramiko.RSAKey(filename=CHAVE_CLIENTE)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, 2222))
    s.listen(50)
    while True:
        cliente, _ = s.accept()
        threading.Thread(target=atender_ssh, daemon=True,
                         args=(cliente, endurecido, chave_host, chave_autorizada)).start()


# ---------------------------------------------------------------- FTP
def servico_ftp(pasta_publica):
    from pyftpdlib.authorizers import DummyAuthorizer
    from pyftpdlib.handlers import FTPHandler
    from pyftpdlib.servers import FTPServer
    import logging
    logging.getLogger("pyftpdlib").setLevel(logging.WARNING)
    aut = DummyAuthorizer()
    aut.add_anonymous(pasta_publica)          # FALHA proposital: login anonimo
    FTPHandler.authorizer = aut               # banner padrao revela "pyftpdlib" e a versao
    FTPServer((HOST, 2121), FTPHandler).serve_forever()


# ---------------------------------------------------------------- HTTP
class AppHomologacao(BaseHTTPRequestHandler):
    """Pagina simples que representa a aplicacao em homologacao."""
    endurecido = False

    def do_GET(self):
        corpo = ("<!doctype html><html><head><meta charset='utf-8'>"
                 "<title>Sistema em Homologacao</title></head><body>"
                 "<h1>Sistema em Homologacao</h1><p>Ambiente de testes (laboratorio).</p>"
                 "</body></html>").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        if self.endurecido:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def version_string(self):
        # no modo inseguro mostra "SimpleHTTP/x Python/y"; no endurecido esconde
        return "servidor" if self.endurecido else super().version_string()

    def log_message(self, *args):
        pass


class ListagemSilenciosa(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def servico_http_app(endurecido):
    AppHomologacao.endurecido = endurecido
    ThreadingHTTPServer((HOST, 8080), AppHomologacao).serve_forever()


def servico_http_listagem(pasta_publica):
    handler = functools.partial(ListagemSilenciosa, directory=pasta_publica)
    ThreadingHTTPServer((HOST, 8000), handler).serve_forever()


# ---------------------------------------------------------------- main
def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("inseguro", "endurecido"):
        print("uso: python laboratorio.py inseguro|endurecido")
        sys.exit(1)
    endurecido = sys.argv[1] == "endurecido"
    publica = preparar_pasta()

    servicos = [("SSH 2222", servico_ssh, (endurecido,)),
                ("HTTP 8080 (aplicacao)", servico_http_app, (endurecido,))]
    if not endurecido:
        servicos += [("FTP 2121 (anonimo)", servico_ftp, (publica,)),
                     ("HTTP 8000 (listagem de arquivos)", servico_http_listagem, (publica,))]

    print(f"Laboratorio no modo {sys.argv[1].upper()} - escutando somente em {HOST}")
    for nome, func, args in servicos:
        threading.Thread(target=func, args=args, daemon=True).start()
        print(f"  [ativo] {nome}")
    print("Ctrl+C para parar.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        print("\nLaboratorio encerrado.")


if __name__ == "__main__":
    main()
