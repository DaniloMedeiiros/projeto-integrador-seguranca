# Entrega 3 - Varredura de portas e serviços

**Disciplina:** Segurança da Informação - UNIT (Sistemas de Informação/ADS)
**Docente:** Ana Carla do Nascimento Santos
**Aluno:** Carlos Danilo Medeiros Cavalcante

## O que foi feito
Simulei um "servidor de homologação" no meu próprio computador (`laboratorio.py`) e avaliei com o **Nmap**
quais serviços estavam expostos. Depois reduzi a superfície de ataque (modo `endurecido`) e repeti a
varredura para comparar o **antes** e o **depois**. A varredura também pegou os serviços reais do meu Windows.

Autorização e escopo: [`AUTORIZACAO_E_ESCOPO.md`](AUTORIZACAO_E_ESCOPO.md) - **só `127.0.0.1`**, máquina própria.

## Como rodar (Windows)
Requer Python 3.10+ e Nmap (testado no 7.993, baixado de nmap.org).
```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

# terminal 1: laboratorio no modo inseguro
python laboratorio.py inseguro
# terminal 2: varredura + tabela + testes do SSH
.\varredura.ps1 antes
python gerar_tabela.py antes
python testes_ssh.py inseguro

# Ctrl+C no terminal 1 e depois:
python laboratorio.py endurecido
.\varredura.ps1 depois
python gerar_tabela.py depois
python testes_ssh.py endurecido
```
Se o PowerShell bloquear o script: `powershell -ExecutionPolicy Bypass -File .\varredura.ps1 antes`.

## Arquivos
| Arquivo | Função |
|---|---|
| `laboratorio.py` | Sobe os serviços do laboratório (SSH, FTP, HTTP) só em 127.0.0.1, modo `inseguro` ou `endurecido` |
| `varredura.ps1` | Roda os comandos do Nmap e salva tudo em `evidencias/<fase>/` |
| `gerar_tabela.py` | Lê o XML do Nmap e monta a tabela porta/protocolo/serviço/risco/recomendação (`.md` e `.csv`) |
| `testes_ssh.py` | 5 testes com paramiko: métodos de login, senha, chave certa/errada, cliente com cifra antiga |
| `sshd_config_recomendado` | Proposta de configuração para um OpenSSH real |
| `evidencias/` | Saídas reais do Nmap, tabelas e testes (antes e depois) |

## Comandos do Nmap usados
```
nmap -sV -p- -T4 -oN 01_todas_portas.txt -oX 01_todas_portas.xml 127.0.0.1
nmap -sV -sC -p 2121,2222,8000,8080 127.0.0.1
nmap -sV -p 2222 --script ssh-auth-methods,ssh2-enum-algos,ssh-hostkey 127.0.0.1
nmap -sV -p 8080 --script http-headers,http-title 127.0.0.1
nmap -sU --top-ports 20 127.0.0.1
```

## Resultado resumido
| | Antes | Depois |
|---|---|---|
| Portas TCP abertas/filtradas | 19 | 17 |
| Riscos ALTO | 3 (FTP anônimo, listagem HTTP, SMB) | 1 (SMB do Windows) |
| SSH: métodos de login | `publickey`, `password` | só `publickey` |
| SSH: cifras | inclui `aes*-cbc`, `3des-cbc`, `hmac-sha1`, `hmac-md5` | só CTR/GCM e SHA-2 |
| Banner | `Paramiko Python sshd 5.1.0`, `Python/3.12.10` | `SSH-2.0-Servidor`, `servidor` |
| Cabeçalhos HTTP de segurança | nenhum | CSP, X-Frame-Options, nosniff, Referrer-Policy |

As tabelas completas estão em `evidencias/antes/tabela_riscos.md` e `evidencias/depois/tabela_riscos.md`.

## Limitações
- Varredura feita só na interface de loopback. Um serviço que escuta só no IP da rede (ex.: NetBIOS 139)
  não aparece no Nmap em 127.0.0.1; por isso juntei a lista de processos/portas (`06_processos_portas.txt`).
- Os serviços reais do Windows (SMB, Steam, Spotify) ficaram só como recomendação: não mudei a configuração
  do sistema durante o trabalho.
- O SSH do laboratório é feito com paramiko (não é um OpenSSH real); a proposta para OpenSSH está em `sshd_config_recomendado`.
