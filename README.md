# Projeto Integrador - Segurança Aplicada ao Desenvolvimento

**Universidade Tiradentes (UNIT)** - Sistemas de Informação/ADS
**Disciplina:** Segurança da Informação
**Docente:** Ana Carla do Nascimento Santos
**Aluno:** Carlos Danilo Medeiros Cavalcante

Projeto com quatro entregas semanais. Cada pasta tem o código, um README próprio e as evidências de execução.

| Entrega | Tema | Pasta | Status |
|---|---|---|---|
| 1 | Criptografia assimétrica e confiança (AES-GCM + RSA-OAEP e assinatura Ed25519) | `entrega1-criptografia/` | Concluída |
| 2 | Hash e autenticação segura (cadastro/login com scrypt) | `entrega2-hash-autenticacao/` | Concluída |
| 3 | Varredura de portas e serviços (Nmap, laboratório local, SSH) | `entrega3-varredura-portas/` | Concluída |
| 4 | Auditoria e correção de vulnerabilidades (Bandit, pip-audit, OWASP Top 10) | `entrega4-auditoria-vulnerabilidades/` | Concluída |

## Como rodar
Requer Python 3.10+. Nenhum algoritmo criptográfico foi implementado por conta própria: tudo usa bibliotecas
consolidadas (`cryptography`, `paramiko`, `werkzeug`). A Entrega 3 também precisa do Nmap instalado.
Todos os testes rodam só na minha máquina (`127.0.0.1`) e com dados fictícios.
```bash
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt

cd entrega1-criptografia && python demo.py && cd ..
cd entrega2-hash-autenticacao && python demo2.py && python -m unittest -v testes && cd ..
cd entrega4-auditoria-vulnerabilidades && python testes_ataques.py && cd ..
```
A Entrega 3 usa dois terminais (laboratório + varredura); o passo a passo está no README dela.
