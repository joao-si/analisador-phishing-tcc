"""
Baixa uma amostra ALEATÓRIA de e-mails (.eml) do repositório Phishing Pot
(github.com/rf-peixoto/phishing_pot), um arquivo por vez, com tentativas
automáticas. Se a internet cair, rode de novo: ele continua de onde parou.

Uso (dentro da pasta TCC_Phishing):
    python baixar_phishing_pot.py
    python baixar_phishing_pot.py --trocar-sem-remetente
    python baixar_phishing_pot.py --excluir sample-8473.eml --trocar-sem-remetente

Opções:
    --excluir NOME ...        descarta arquivos (ex.: removidos pelo antivírus) e sorteia substitutos
    --trocar-sem-remetente    descarta sozinho os .eml da pasta sem endereço no From e sorteia substitutos
    --quantidade / --destino / --semente

Os descartados ficam gravados em excluidos_phishing_pot.json (não precisa repetir).
Gera também: lista_phishing_pot.json (cache) e amostra_phishing_pot.txt (use no TCC).
Precisa da biblioteca requests (pip install requests).
"""
import argparse
import json
import os
import random
import re
import time
from email import policy
from email.parser import BytesParser
from urllib.parse import quote

import requests

REPO = "rf-peixoto/phishing_pot"
BRANCH = "main"
PASTA_REPO = "email/"
CACHE = "lista_phishing_pot.json"
EXCLUIDOS = "excluidos_phishing_pot.json"
CABECALHO = {"User-Agent": "tcc-phishing-download"}
REGEX_EMAIL = re.compile(r"[\w\.-]+@[\w\.-]+")


def pegar(url, tentativas=8, timeout=30):
    """GET com tentativas e espera crescente. Devolve a resposta ou None."""
    for n in range(1, tentativas + 1):
        try:
            r = requests.get(url, timeout=timeout, headers=CABECALHO)
            if r.status_code == 200:
                return r
            print(f"   [aviso] HTTP {r.status_code} (tentativa {n}/{tentativas})")
        except requests.RequestException as e:
            print(f"   [aviso] falha de conexão ({type(e).__name__}) (tentativa {n}/{tentativas})")
        time.sleep(min(2 ** n, 30))
    return None


def listar_arquivos():
    if os.path.exists(CACHE):
        with open(CACHE, encoding="utf-8") as f:
            caminhos = json.load(f)
        print(f"[OK] Lista carregada do cache: {len(caminhos)} arquivos.")
        return caminhos

    print("Obtendo a lista de arquivos do repositório...")
    url = f"https://api.github.com/repos/{REPO}/git/trees/{BRANCH}?recursive=1"
    r = pegar(url)
    if r is None:
        raise SystemExit("Não consegui obter a lista. Tente de novo em alguns minutos "
                         "ou por outra rede (ex.: 4G do celular).")
    dados = r.json()
    if dados.get("truncated"):
        print("[AVISO] A lista veio truncada pelo GitHub; a amostra será feita sobre a parte listada.")
    caminhos = sorted(
        item["path"] for item in dados.get("tree", [])
        if item.get("type") == "blob"
        and item["path"].startswith(PASTA_REPO)
        and item["path"].lower().endswith(".eml")
    )
    if not caminhos:
        raise SystemExit("Nenhum .eml encontrado em 'email/'. A estrutura do repositório pode ter mudado.")
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(caminhos, f)
    print(f"[OK] {len(caminhos)} arquivos .eml encontrados.")
    return caminhos


def achar_sem_remetente(pasta):
    """Nomes dos .eml da pasta cujo From não tem um endereço de e-mail analisável."""
    achados = set()
    if not os.path.isdir(pasta):
        return achados
    for nome in os.listdir(pasta):
        if not nome.lower().endswith(".eml"):
            continue
        with open(os.path.join(pasta, nome), "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f, headersonly=True)
        if not REGEX_EMAIL.search(str(msg.get("From", "") or "")):
            achados.add(nome)
    return achados


def carregar_excluidos():
    if os.path.exists(EXCLUIDOS):
        with open(EXCLUIDOS, encoding="utf-8") as f:
            return set(json.load(f))
    return set()


def salvar_excluidos(excluidos):
    with open(EXCLUIDOS, "w", encoding="utf-8") as f:
        json.dump(sorted(excluidos), f, indent=1)


def apagar_da_pasta(pasta, nomes):
    for nome in nomes:
        caminho = os.path.join(pasta, nome)
        if os.path.isfile(caminho):
            try:
                os.remove(caminho)
            except OSError as e:
                print(f"   [aviso] não consegui apagar {nome}: {e}")


def rodada(caminhos, args, excluidos):
    """Sorteia a amostra (pulando os excluídos), baixa o que falta e devolve (amostra, falhas)."""
    total = len(caminhos)
    qtd = min(args.quantidade, total)
    # Sorteia a mais (qtd + excluídos) com a mesma semente: os primeiros sorteados
    # continuam iguais, então só os arquivos excluídos são substituídos.
    sorteio = random.Random(args.semente).sample(caminhos, min(qtd + len(excluidos), total))
    amostra = [c for c in sorteio if os.path.basename(c) not in excluidos][:qtd]

    baixados = pulados = falhas = 0
    for i, caminho in enumerate(amostra, 1):
        nome = os.path.basename(caminho)
        destino = os.path.join(args.destino, nome)
        if os.path.exists(destino) and os.path.getsize(destino) > 0:
            pulados += 1
            continue
        print(f"[{i}/{qtd}] {nome}", end="\r")
        url = f"https://raw.githubusercontent.com/{REPO}/{BRANCH}/{quote(caminho)}"
        r = pegar(url)
        if r is None:
            falhas += 1
            print(f"\n   [FALHOU] {nome}")
            continue
        with open(destino, "wb") as f:
            f.write(r.content)
        baixados += 1
    print(f"\nBaixados agora: {baixados} | Já existiam: {pulados} | Falhas: {falhas}")
    return amostra, falhas


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quantidade", type=int, default=500)
    ap.add_argument("--destino", default=os.path.join("dataset", "phishing"))
    ap.add_argument("--semente", type=int, default=42, help="semente do sorteio (reprodutibilidade)")
    ap.add_argument("--excluir", nargs="*", default=[], help="nomes de arquivos a descartar")
    ap.add_argument("--trocar-sem-remetente", action="store_true",
                    help="descarta sozinho os .eml sem endereço no From e sorteia substitutos")
    args = ap.parse_args()

    os.makedirs(args.destino, exist_ok=True)
    caminhos = listar_arquivos()
    nomes_repo = {os.path.basename(c) for c in caminhos}

    excluidos = carregar_excluidos()
    for nome in args.excluir:
        if nome in nomes_repo:
            excluidos.add(nome)
        else:
            print(f"[aviso] '{nome}' não existe no repositório; ignorado.")

    for rodada_n in range(1, 6):
        if args.trocar_sem_remetente:
            novos = achar_sem_remetente(args.destino) - excluidos
            if novos:
                print(f"Sem remetente analisável (serão trocados): {', '.join(sorted(novos))}")
                excluidos |= novos
        salvar_excluidos(excluidos)
        apagar_da_pasta(args.destino, excluidos)
        amostra, falhas = rodada(caminhos, args, excluidos)
        if not args.trocar_sem_remetente or falhas:
            break
        if not (achar_sem_remetente(args.destino) - excluidos):
            break  # todos os arquivos da pasta têm remetente

    total, qtd = len(caminhos), len(amostra)
    with open("amostra_phishing_pot.txt", "w", encoding="utf-8") as f:
        f.write(f"Repositório: https://github.com/{REPO} (branch {BRANCH})\n")
        f.write(f"Data do download: {time.strftime('%d/%m/%Y')}\n")
        f.write(f"Total de .eml em '{PASTA_REPO}': {total}\n")
        f.write(f"Amostra aleatória: {qtd} arquivos (semente {args.semente})\n")
        if excluidos:
            f.write(f"Descartados e substituídos por novos sorteios ({len(excluidos)}): "
                    + ", ".join(sorted(excluidos)) + "\n")
            f.write("Motivos: removidos pelo antivírus ou sem endereço de remetente analisável.\n")
        f.write("\n" + "\n".join(amostra) + "\n")

    existentes = sum(1 for n in os.listdir(args.destino) if n.lower().endswith(".eml"))
    print("=" * 60)
    print(f"Total no repositório (N): {total} | Amostra: {qtd} | Descartados: {len(excluidos)}")
    print(f"Arquivos .eml na pasta {args.destino}: {existentes}")
    if falhas or existentes != qtd:
        print("Ainda falta algo: rode o comando de novo (ele continua de onde parou).")
    else:
        print("Concluído.")


if __name__ == "__main__":
    main()
