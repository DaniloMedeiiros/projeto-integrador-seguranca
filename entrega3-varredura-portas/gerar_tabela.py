"""
Entrega 3 - Gera a tabela porta/protocolo/servico/risco/recomendacao
Aluno: Carlos Danilo Medeiros Cavalcante

Le o XML do Nmap (saida -oX) e junta com a minha analise de risco de cada porta.
Uso:
    python gerar_tabela.py antes
    python gerar_tabela.py depois
Gera evidencias/<fase>/tabela_riscos.md e tabela_riscos.csv
"""
import os
import csv
import sys
import xml.etree.ElementTree as ET   # so le o arquivo gerado pelo proprio Nmap

PASTA = os.path.dirname(os.path.abspath(__file__))

# Analise manual: porta -> (origem, necessaria?, risco, recomendacao)
ANALISE = {
    # ---------- servicos do laboratorio (o "servidor de homologacao") ----------
    2121: ("Laboratorio (FTP)", "Nao", "ALTO",
           "FTP sem criptografia e com login anonimo: qualquer um baixa arquivos e senhas trafegam em "
           "texto puro. Desligar; se precisar transferir arquivo, usar SFTP (via SSH)."),
    2222: ("Laboratorio (SSH)", "Sim", "MEDIO",
           "Necessario para administracao, mas aceita senha (forca bruta) e algoritmos antigos (CBC, SHA-1) "
           "e mostra a versao. Usar so chave publica, algoritmos modernos, MaxAuthTries baixo e liberar so pela VPN/IP da equipe."),
    8000: ("Laboratorio (HTTP arquivos)", "Nao", "ALTO",
           "Listagem de diretorio expondo arquivo de configuracao com senha (ficticia). Servidor esquecido: "
           "desligar e retirar arquivos sensiveis do servidor."),
    8080: ("Laboratorio (aplicacao)", "Sim", "MEDIO",
           "E a aplicacao, entao precisa ficar. Mas usa HTTP sem TLS, revela 'Python/versao' e nao manda "
           "cabecalhos de seguranca. Colocar atras de proxy com HTTPS, esconder versao e adicionar CSP/X-Frame-Options."),
    # ---------- servicos reais do meu Windows ----------
    135: ("Windows (RPC/svchost)", "Sim (SO)", "MEDIO",
          "Servico do proprio Windows, escuta em todas as interfaces. Manter bloqueado no firewall para a rede publica."),
    137: ("Windows (NetBIOS)", "Nao", "BAIXO",
          "Filtrado. NetBIOS sobre TCP/IP pode ser desativado no adaptador de rede se nao usar compartilhamento antigo."),
    445: ("Windows (SMB/System)", "Nao (uso pessoal)", "ALTO",
          "SMB ja foi porta de entrada de worms (ex.: WannaCry/EternalBlue). Nao compartilho pastas: desativar o "
          "compartilhamento ou bloquear a 445 no firewall; manter o SMBv1 desligado e o Windows atualizado."),
    5040: ("Windows (svchost - CDP)", "Nao", "BAIXO",
           "Servico de dispositivos conectados do Windows, em 0.0.0.0. Pode ser desativado se nao usar 'Compartilhar com dispositivos proximos'."),
    6463: ("Discord (RPC local)", "Opcional", "BAIXO",
           "So escuta em 127.0.0.1 (nao e visivel pela rede). Aceitavel; fechar o app quando nao usar."),
    27036: ("Steam (streaming)", "Nao", "MEDIO",
            "Escuta em 0.0.0.0 para streaming na rede local. Desativar 'Remote Play/Streaming' se nao usar, "
            "ou garantir que o firewall bloqueia em redes publicas."),
    52895: ("Steam (servidor web local)", "Opcional", "BAIXO", "So em 127.0.0.1. Aceitavel."),
    52896: ("Steam (servidor web local)", "Opcional", "BAIXO", "So em 127.0.0.1. Aceitavel."),
    57691: ("Spotify (conexao local)", "Nao", "MEDIO",
            "Escuta em 0.0.0.0 (Spotify Connect). Desativar 'mostrar dispositivos locais' ou bloquear no firewall em redes publicas."),
}
RPC_DINAMICAS = ("Windows (RPC dinamica)", "Sim (SO)", "BAIXO",
                 "Portas RPC altas do Windows (lsass, wininit, spoolsv, services). Manter firewall ativo; "
                 "desligar o Spooler de impressao (spoolsv) se nao usar impressora.")


# portas altas que o Nmap 7.993 nao identificou, mas o 06_processos_portas.txt mostra que sao do
# Windows (lsass, wininit, svchost, spoolsv, services) -> RPC dinamica
PORTAS_RPC_CONFIRMADAS = {49664, 49665, 49666, 49667, 49668, 49670}


def ler_nmap(caminho):
    portas = []
    raiz = ET.parse(caminho).getroot()
    for p in raiz.iter("port"):
        estado = p.find("state").get("state")
        if estado not in ("open", "filtered", "open|filtered"):
            continue
        s = p.find("service")
        nome = s.get("name", "unknown") if s is not None else "unknown"
        versao = " ".join(filter(None, [s.get("product"), s.get("version")])) if s is not None else ""
        if s is not None and s.get("tunnel"):
            nome = f"{s.get('tunnel')}/{nome}"
        portas.append((int(p.get("portid")), p.get("protocol"), estado, nome, versao))
    return portas


def main():
    fase = sys.argv[1] if len(sys.argv) > 1 else "antes"
    pasta = os.path.join(PASTA, "evidencias", fase)
    portas = ler_nmap(os.path.join(pasta, "01_todas_portas.xml"))

    linhas = []
    for porta, proto, estado, nome, versao in portas:
        if porta in ANALISE:
            origem, nec, risco, rec = ANALISE[porta]
        elif nome == "msrpc" or porta in PORTAS_RPC_CONFIRMADAS:
            origem, nec, risco, rec = RPC_DINAMICAS
        else:
            origem, nec, risco, rec = ("Nao identificado", "Verificar", "MEDIO",
                                       "Descobrir o processo dono da porta e fechar se nao for necessario.")
        linhas.append([f"{porta}", proto.upper(), estado, f"{nome} {versao}".strip(), origem, nec, risco, rec])

    with open(os.path.join(pasta, "tabela_riscos.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["Porta", "Protocolo", "Estado", "Servico (Nmap)", "Origem", "Necessaria?", "Risco", "Recomendacao"])
        w.writerows(linhas)

    with open(os.path.join(pasta, "tabela_riscos.md"), "w", encoding="utf-8") as f:
        f.write(f"# Tabela de riscos - fase: {fase}\n\n")
        f.write("| Porta | Protocolo | Estado | Servico (Nmap) | Origem | Necessaria? | Risco | Recomendacao |\n")
        f.write("|---|---|---|---|---|---|---|---|\n")
        for l in linhas:
            f.write("| " + " | ".join(l) + " |\n")

    contagem = {r: sum(1 for l in linhas if l[6] == r) for r in ("ALTO", "MEDIO", "BAIXO")}
    print(f"Fase {fase}: {len(linhas)} portas abertas/filtradas -> {contagem}")
    for l in linhas:
        print(f"  {l[0]:>6}/{l[1]:<3} {l[3][:40]:<40} {l[6]}")


if __name__ == "__main__":
    main()
