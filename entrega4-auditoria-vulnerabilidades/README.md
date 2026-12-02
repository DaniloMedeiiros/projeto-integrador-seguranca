# Entrega 4 - Auditoria e correção de vulnerabilidades

**Disciplina:** Segurança da Informação - UNIT (Sistemas de Informação/ADS)
**Docente:** Ana Carla do Nascimento Santos
**Aluno:** Carlos Danilo Medeiros Cavalcante

## O que foi feito
Auditei uma aplicação web pequena em Flask (**Mural de Notas**: login e notas pessoais) antes de ela ser
"publicada". A auditoria juntou três coisas:
1. **SAST** com **Bandit** (análise do código-fonte);
2. **SCA** com **pip-audit** (dependências com CVE conhecidas);
3. **Revisão manual** do código guiada pelo **OWASP Top 10** e pelo **OWASP ASVS**, com testes de ataque.

Depois corrigi tudo em `app_corrigida/` e rodei os **mesmos ataques** nas duas versões.

## Como rodar
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

python testes_ataques.py                     # 20 testes + tabela antes x depois
bandit -r app_vulneravel                     # SAST antes
bandit -r app_corrigida                      # SAST depois
pip-audit -r app_vulneravel\requirements.txt # dependências antes
pip-audit -r app_corrigida\requirements.txt  # dependências depois

# para abrir no navegador (só em 127.0.0.1):
python app_vulneravel\app.py                 # http://127.0.0.1:5000
python app_corrigida\app.py                  # http://127.0.0.1:5001
```
Usuários fictícios do laboratório: `alice` / `alice-lab-2026` e `bruno` / `bruno-lab-2026`.

## Vulnerabilidades encontradas e corrigidas
| Cód. | Falha | OWASP Top 10 | Achada por | Correção |
|---|---|---|---|---|
| V01 | SQL Injection no login (f-string no SQL) | A03 Injection | Bandit B608 + manual | Consulta parametrizada (`?`) |
| V02 | Senha em MD5 sem sal | A02 Falhas criptográficas | Bandit B324 | scrypt com sal (Werkzeug) |
| V03 | XSS armazenado (`\|safe` no template) | A03 Injection | Manual | Autoescape do Jinja, sem `\|safe` |
| V04 | IDOR: abrir nota de outro usuário pelo id | A01 Controle de acesso | Manual | `WHERE id=? AND dono_id=?` |
| V05 | `SECRET_KEY="chave123"` no código (sessão forjável) | A02 / A07 | Bandit B105 | Chave de 32 bytes aleatória/variável de ambiente |
| V06 | Formulários sem token CSRF | A01 | Manual | Token por sessão + `hmac.compare_digest` + SameSite |
| V07 | Injeção de comando no ping (`shell=True`) | A03 Injection | Bandit B602 | Valida IP com `ipaddress` e usa lista sem shell |
| V08 | Login sem limite de tentativas e sem log | A07 / A09 | Manual | Bloqueio após 5 erros/15 min + `seguranca.log` |
| V09 | `debug=True`, cookie sem HttpOnly, sem cabeçalhos | A05 Configuração | Bandit B201 + manual | Debug off, HttpOnly/SameSite, CSP, X-Frame-Options |
| V10 | Flask 2.2.2 / Werkzeug 2.2.2 / Jinja2 3.1.2 | A06 Componentes vulneráveis | pip-audit (33 avisos) | Versões atuais (0 avisos) |

## Resultado (evidências em `evidencias/`)
| Ferramenta | Antes | Depois |
|---|---|---|
| Ataques (`testes_ataques.py`) | 9 de 9 explorados | 0 de 9 explorados |
| Bandit | 6 problemas (3 altos, 1 médio, 2 baixos) | 0 (3 marcados com `# nosec` e justificados) |
| pip-audit | 33 vulnerabilidades em 3 pacotes | 0 |

Observação importante: o Bandit **não achou** o XSS, o IDOR, o CSRF e a falta de limite de login.
Essas falhas só apareceram na revisão manual e nos testes, por isso a auditoria não pode depender só de ferramenta.

## Limitações
- O limite de tentativas fica na memória (some se reiniciar e não funciona com vários servidores); em produção usar Redis ou o próprio proxy.
- Rodei com o servidor de desenvolvimento do Flask; para publicar de verdade usar Waitress/Gunicorn atrás de HTTPS (`HTTPS=1` liga o cookie `Secure`).
- Não usei DAST automático (ex.: OWASP ZAP); os ataques foram escritos à mão em `testes_ataques.py`.
