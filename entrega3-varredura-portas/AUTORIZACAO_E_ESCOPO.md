# Autorização e escopo da varredura

**Atividade:** Projeto Integrador - Entrega 3 (Varredura de portas e serviços)
**Responsável pelos testes:** Carlos Danilo Medeiros Cavalcante
**Data:** 01/12/2026

## Autorização
Eu, Carlos Danilo Medeiros Cavalcante, sou o dono e único usuário do computador usado nos testes
(notebook pessoal com Windows 11 Pro). Autorizo a realização das varreduras descritas abaixo,
exclusivamente para fins acadêmicos, dentro da disciplina de Segurança da Informação da UNIT.

## Escopo (o que PODE ser testado)
| Item | Valor |
|---|---|
| Alvo | `127.0.0.1` (interface de loopback do meu próprio computador) |
| Portas | TCP 1-65535 e as 20 portas UDP mais comuns |
| Serviços de laboratório | SSH 2222, FTP 2121, HTTP 8000, HTTP 8080 (criados por `laboratorio.py`) |
| Ferramenta | Nmap 7.80 (Windows) |
| Técnicas | descoberta de portas, detecção de versão (`-sV`) e scripts NSE das categorias *default/safe* |
| Janela | 01/12/2026, à noite |

## Fora do escopo (o que NÃO pode ser testado)
- Qualquer outro IP: roteador, outros aparelhos da casa, rede da faculdade, internet.
- Ataques de força bruta, exploração de falhas, negação de serviço (DoS) ou scripts *intrusive*/*exploit*/*dos*.
- Uso de dados reais ou credenciais de terceiros (todas as senhas/arquivos do laboratório são fictícios).

## Cuidados
- Os serviços do laboratório só escutam em `127.0.0.1`, então não ficam visíveis para a rede local.
- Os serviços são desligados (Ctrl+C) assim que os testes acabam.
- Os resultados não contêm informações de outras pessoas.
