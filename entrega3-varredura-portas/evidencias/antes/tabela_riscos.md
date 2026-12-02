# Tabela de riscos - fase: antes

| Porta | Protocolo | Estado | Servico (Nmap) | Origem | Necessaria? | Risco | Recomendacao |
|---|---|---|---|---|---|---|---|
| 135 | TCP | open | msrpc Microsoft Windows RPC | Windows (RPC/svchost) | Sim (SO) | MEDIO | Servico do proprio Windows, escuta em todas as interfaces. Manter bloqueado no firewall para a rede publica. |
| 137 | TCP | filtered | netbios-ns | Windows (NetBIOS) | Nao | BAIXO | Filtrado. NetBIOS sobre TCP/IP pode ser desativado no adaptador de rede se nao usar compartilhamento antigo. |
| 445 | TCP | open | microsoft-ds | Windows (SMB/System) | Nao (uso pessoal) | ALTO | SMB ja foi porta de entrada de worms (ex.: WannaCry/EternalBlue). Nao compartilho pastas: desativar o compartilhamento ou bloquear a 445 no firewall; manter o SMBv1 desligado e o Windows atualizado. |
| 2121 | TCP | open | ftp pyftpdlib 2.2.0 | Laboratorio (FTP) | Nao | ALTO | FTP sem criptografia e com login anonimo: qualquer um baixa arquivos e senhas trafegam em texto puro. Desligar; se precisar transferir arquivo, usar SFTP (via SSH). |
| 2222 | TCP | open | ssh Paramiko Python sshd 5.1.0 | Laboratorio (SSH) | Sim | MEDIO | Necessario para administracao, mas aceita senha (forca bruta) e algoritmos antigos (CBC, SHA-1) e mostra a versao. Usar so chave publica, algoritmos modernos, MaxAuthTries baixo e liberar so pela VPN/IP da equipe. |
| 5040 | TCP | open | unknown | Windows (svchost - CDP) | Nao | BAIXO | Servico de dispositivos conectados do Windows, em 0.0.0.0. Pode ser desativado se nao usar 'Compartilhar com dispositivos proximos'. |
| 6463 | TCP | open | unknown | Discord (RPC local) | Opcional | BAIXO | So escuta em 127.0.0.1 (nao e visivel pela rede). Aceitavel; fechar o app quando nao usar. |
| 8000 | TCP | open | http SimpleHTTPServer 0.6 | Laboratorio (HTTP arquivos) | Nao | ALTO | Listagem de diretorio expondo arquivo de configuracao com senha (ficticia). Servidor esquecido: desligar e retirar arquivos sensiveis do servidor. |
| 8080 | TCP | open | http BaseHTTPServer 0.6 | Laboratorio (aplicacao) | Sim | MEDIO | E a aplicacao, entao precisa ficar. Mas usa HTTP sem TLS, revela 'Python/versao' e nao manda cabecalhos de seguranca. Colocar atras de proxy com HTTPS, esconder versao e adicionar CSP/X-Frame-Options. |
| 27036 | TCP | open | ssl/steam Valve Steam In-Home Streaming service | Steam (streaming) | Nao | MEDIO | Escuta em 0.0.0.0 para streaming na rede local. Desativar 'Remote Play/Streaming' se nao usar, ou garantir que o firewall bloqueia em redes publicas. |
| 49664 | TCP | open | unknown | Windows (RPC dinamica) | Sim (SO) | BAIXO | Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; desligar o Spooler de impressao (spoolsv) se nao usar impressora. |
| 49665 | TCP | open | unknown | Windows (RPC dinamica) | Sim (SO) | BAIXO | Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; desligar o Spooler de impressao (spoolsv) se nao usar impressora. |
| 49666 | TCP | open | unknown | Windows (RPC dinamica) | Sim (SO) | BAIXO | Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; desligar o Spooler de impressao (spoolsv) se nao usar impressora. |
| 49667 | TCP | open | unknown | Windows (RPC dinamica) | Sim (SO) | BAIXO | Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; desligar o Spooler de impressao (spoolsv) se nao usar impressora. |
| 49668 | TCP | open | unknown | Windows (RPC dinamica) | Sim (SO) | BAIXO | Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; desligar o Spooler de impressao (spoolsv) se nao usar impressora. |
| 49670 | TCP | open | unknown | Windows (RPC dinamica) | Sim (SO) | BAIXO | Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; desligar o Spooler de impressao (spoolsv) se nao usar impressora. |
| 52895 | TCP | open | unknown | Steam (servidor web local) | Opcional | BAIXO | So em 127.0.0.1. Aceitavel. |
| 52896 | TCP | open | unknown | Steam (servidor web local) | Opcional | BAIXO | So em 127.0.0.1. Aceitavel. |
| 57691 | TCP | open | unknown | Spotify (conexao local) | Nao | MEDIO | Escuta em 0.0.0.0 (Spotify Connect). Desativar 'mostrar dispositivos locais' ou bloquear no firewall em redes publicas. |
