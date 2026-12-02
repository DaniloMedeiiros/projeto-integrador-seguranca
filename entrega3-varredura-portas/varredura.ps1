# Entrega 3 - Varredura de portas e servicos
# Aluno: Carlos Danilo Medeiros Cavalcante
#
# Roda as varreduras do Nmap SOMENTE no escopo autorizado (127.0.0.1).
# Uso (com o laboratorio rodando em outro terminal):
#   .\varredura.ps1 antes      (laboratorio no modo inseguro)
#   .\varredura.ps1 depois     (laboratorio no modo endurecido)

param([Parameter(Mandatory=$true)][ValidateSet("antes","depois")][string]$fase)

$ALVO  = "127.0.0.1"                       # escopo autorizado: nada alem disso
$NMAP  = "nmap"
if (-not (Get-Command nmap -ErrorAction SilentlyContinue)) { $NMAP = "C:\Program Files (x86)\Nmap\nmap.exe" }
$SAIDA = Join-Path $PSScriptRoot "evidencias\$fase"
New-Item -ItemType Directory -Force $SAIDA | Out-Null

Write-Host "== Fase: $fase | alvo: $ALVO | inicio: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss') =="

# 1) Descoberta: todas as 65535 portas TCP + deteccao de versao (comando pedido no plano)
& $NMAP -sV -p- -T4 -oN "$SAIDA\01_todas_portas.txt" -oX "$SAIDA\01_todas_portas.xml" $ALVO

# 2) Detalhe das portas do laboratorio com scripts NSE seguros (categoria "default/safe")
& $NMAP -sV -sC -p 2121,2222,8000,8080 -oN "$SAIDA\02_servicos_lab.txt" $ALVO

# 3) Analise do SSH: metodos de autenticacao, algoritmos e chave do servidor
#    (-sV e necessario porque a 2222 nao e a porta padrao do SSH)
& $NMAP -sV -p 2222 --script ssh-auth-methods,ssh2-enum-algos,ssh-hostkey -oN "$SAIDA\03_ssh.txt" $ALVO

# 4) Cabecalhos HTTP da aplicacao
& $NMAP -sV -p 8080 --script http-headers,http-title -oN "$SAIDA\04_http_app.txt" $ALVO

# 5) Varredura UDP das 20 portas mais comuns
& $NMAP -sU --top-ports 20 -oN "$SAIDA\05_udp_top20.txt" $ALVO

# 6) Complemento (nao e Nmap): qual programa abriu cada porta e em qual interface ela escuta.
#    0.0.0.0/:: = todas as interfaces (pode ser alcancada pela rede); 127.0.0.1 = so local.
Get-NetTCPConnection -State Listen | Sort-Object LocalPort, LocalAddress |
    Select-Object LocalAddress, LocalPort, @{n="Processo";e={(Get-Process -Id $_.OwningProcess -EA SilentlyContinue).ProcessName}} |
    Format-Table -AutoSize | Out-File -Encoding utf8 "$SAIDA\06_processos_portas.txt"
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction |
    Format-Table -AutoSize | Out-File -Encoding utf8 -Append "$SAIDA\06_processos_portas.txt"

Write-Host "== Fim: $(Get-Date -Format 'dd/MM/yyyy HH:mm:ss'). Evidencias em $SAIDA =="
