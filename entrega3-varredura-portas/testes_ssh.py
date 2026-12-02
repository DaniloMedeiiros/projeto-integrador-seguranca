"""
Entrega 3 - Testes do SSH do laboratorio (paramiko como cliente)
Aluno: Carlos Danilo Medeiros Cavalcante

Confere, na pratica, o que a varredura mostrou sobre o SSH (porta 2222).
Uso (com o laboratorio rodando):
    python testes_ssh.py inseguro
    python testes_ssh.py endurecido
"""
import os
import sys
import socket
import unittest
import paramiko

HOST, PORTA = "127.0.0.1", 2222
PASTA_LAB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lab_arquivos")
MODO = "inseguro"


def transporte(**kw):
    sock = socket.create_connection((HOST, PORTA), timeout=10)
    t = paramiko.Transport(sock, **kw)
    t.start_client(timeout=10)
    return t


def metodos_anunciados():
    t = transporte()
    try:
        t.auth_none("aluno")
    except paramiko.BadAuthenticationType as e:
        return set(e.allowed_types)
    finally:
        t.close()
    return set()


class TestSSH(unittest.TestCase):

    def test_metodos_de_autenticacao(self):
        metodos = metodos_anunciados()
        print(f"\n    metodos anunciados: {sorted(metodos)}")
        if MODO == "inseguro":
            self.assertIn("password", metodos)
        else:
            self.assertEqual(metodos, {"publickey"})

    def test_login_por_senha_nao_entra(self):
        t = transporte()
        try:
            with self.assertRaises((paramiko.AuthenticationException,)):
                t.auth_password("aluno", "senha_ficticia_123")
        finally:
            t.close()

    def test_chave_autorizada_entra(self):
        chave = paramiko.RSAKey(filename=os.path.join(PASTA_LAB, "cliente_rsa.key"))
        t = transporte()
        try:
            t.auth_publickey("aluno", chave)
            self.assertTrue(t.is_authenticated())
        finally:
            t.close()

    def test_chave_desconhecida_nao_entra(self):
        intrusa = paramiko.RSAKey.generate(3072)
        t = transporte()
        try:
            with self.assertRaises(paramiko.AuthenticationException):
                t.auth_publickey("aluno", intrusa)
        finally:
            t.close()

    def test_cliente_so_com_cifra_cbc(self):
        """Um cliente 'antigo' que so fala aes-cbc + hmac-sha1."""
        sec = paramiko.Transport._preferred_ciphers
        desligar = {"ciphers": [c for c in sec if not c.endswith("-cbc")],
                    "macs": ["hmac-sha2-256", "hmac-sha2-512",
                             "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"]}
        if MODO == "inseguro":
            t = transporte(disabled_algorithms=desligar)
            print(f"\n    cifra negociada: {t.remote_cipher} / mac: {t.remote_mac}")
            self.assertTrue(t.remote_cipher.endswith("-cbc"))
            t.close()
        else:
            with self.assertRaises((paramiko.SSHException, EOFError, OSError)):
                transporte(disabled_algorithms=desligar).close()


if __name__ == "__main__":
    if len(sys.argv) > 1:
        MODO = sys.argv.pop(1)
    print(f"Testando o SSH do laboratorio no modo: {MODO}")
    unittest.main(verbosity=2)
