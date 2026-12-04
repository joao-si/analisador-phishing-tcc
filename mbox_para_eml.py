"""
Converte e-mails de arquivos .mbox (ex.: Google Takeout) em arquivos .eml
individuais, preservando os bytes originais (cabeçalhos completos).

Aceita um arquivo .mbox OU uma pasta (procura todos os .mbox dentro dela).

Uso:
    python mbox_para_eml.py "C:\\Users\\j-vit\\Downloads\\Takeout" dataset\\legitimos --prefixo legitimo --limite 500 --aleatorio

Filtros automáticos (contados e registrados no arquivo amostra_<prefixo>.txt):
  - sem endereço de e-mail no From;
  - sem Return-Path (por padrão; use --aceitar-sem-return-path para desligar);
  - rótulos do Gmail: Enviados, Rascunhos, Spam, Lixeira;
  - mensagens duplicadas (mesmo Message-ID).

Com --aleatorio, sorteia a amostra (semente 42 por padrão) em vez de pegar os primeiros.
"""
import argparse
import mailbox
import os
import random
import re
import time
from email import policy
from email.parser import BytesParser

REGEX_EMAIL = re.compile(r"[\w\.-]+@[\w\.-]+")
ROTULOS_EXCLUIDOS = {
    "enviados", "enviadas", "e-mails enviados", "sent", "sent mail",
    "rascunhos", "drafts", "spam", "lixeira", "trash", "excluídos",
}


def achar_mbox(caminho):
    if os.path.isdir(caminho):
        achados = []
        for raiz, _, arquivos in os.walk(caminho):
            for a in arquivos:
                if a.lower().endswith(".mbox"):
                    achados.append(os.path.join(raiz, a))
        return sorted(achados)
    return [caminho]


def abrir_mbox(caminho):
    try:
        return mailbox.mbox(caminho, create=False)
    except PermissionError:
        raise SystemExit(f"Sem permissão para abrir '{caminho}'. Ele é um arquivo .mbox? "
                         "Se for uma pasta, passe a pasta; se for arquivo, confira o caminho.")


def proximo_numero(pasta, prefixo):
    maior = 0
    for nome in os.listdir(pasta):
        if nome.startswith(prefixo + "_") and nome.endswith(".eml"):
            try:
                maior = max(maior, int(nome[len(prefixo) + 1:-4]))
            except ValueError:
                pass
    return maior + 1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("origem", help="arquivo .mbox ou pasta com .mbox")
    ap.add_argument("destino")
    ap.add_argument("--prefixo", default="email")
    ap.add_argument("--limite", type=int, default=0, help="máximo de e-mails (0 = todos)")
    ap.add_argument("--aleatorio", action="store_true", help="sorteia a amostra em vez de pegar os primeiros")
    ap.add_argument("--semente", type=int, default=42)
    ap.add_argument("--aceitar-sem-return-path", action="store_true")
    args = ap.parse_args()

    arquivos = achar_mbox(args.origem)
    if not arquivos:
        raise SystemExit("Nenhum arquivo .mbox encontrado em: " + args.origem)
    print(f"Arquivos .mbox encontrados: {len(arquivos)}")
    for a in arquivos:
        print("  -", a)

    os.makedirs(args.destino, exist_ok=True)
    caixas, elegiveis = {}, []
    vistos = set()
    motivos = {"sem_from": 0, "sem_return_path": 0, "rotulo_excluido": 0, "duplicado": 0, "ilegivel": 0}
    total = 0

    for caminho in arquivos:
        caixa = abrir_mbox(caminho)
        caixas[caminho] = caixa
        for chave in caixa.keys():
            total += 1
            try:
                bruto = caixa.get_bytes(chave)
                msg = BytesParser(policy=policy.default).parsebytes(bruto, headersonly=True)
            except Exception:
                motivos["ilegivel"] += 1
                continue
            if not REGEX_EMAIL.search(str(msg.get("From", "") or "")):
                motivos["sem_from"] += 1
                continue
            if not args.aceitar_sem_return_path and not msg.get("Return-Path"):
                motivos["sem_return_path"] += 1
                continue
            rotulos = {r.strip().strip('"').lower() for r in str(msg.get("X-Gmail-Labels", "") or "").split(",")}
            if rotulos & ROTULOS_EXCLUIDOS:
                motivos["rotulo_excluido"] += 1
                continue
            mid = str(msg.get("Message-ID", "") or "").strip()
            if mid:
                if mid in vistos:
                    motivos["duplicado"] += 1
                    continue
                vistos.add(mid)
            elegiveis.append((caminho, chave))

    print(f"\nMensagens lidas: {total} | Elegíveis: {len(elegiveis)}")
    for k, v in motivos.items():
        print(f"  descartadas por {k}: {v}")

    limite = args.limite or len(elegiveis)
    if args.aleatorio:
        escolhidos = random.Random(args.semente).sample(elegiveis, min(limite, len(elegiveis)))
    else:
        escolhidos = elegiveis[:limite]

    numero = proximo_numero(args.destino, args.prefixo)
    for caminho, chave in escolhidos:
        destino = os.path.join(args.destino, f"{args.prefixo}_{numero:03d}.eml")
        with open(destino, "wb") as f:
            f.write(caixas[caminho].get_bytes(chave))
        numero += 1

    with open(f"amostra_{args.prefixo}.txt", "w", encoding="utf-8") as f:
        f.write(f"Data da conversão: {time.strftime('%d/%m/%Y')}\n")
        f.write(f"Arquivos .mbox: {len(arquivos)}\n")
        f.write(f"Mensagens lidas: {total} | Elegíveis: {len(elegiveis)} | Selecionadas: {len(escolhidos)}\n")
        f.write(f"Seleção: {'aleatória (semente ' + str(args.semente) + ')' if args.aleatorio else 'primeiras da lista'}\n")
        f.write("Descartadas: " + ", ".join(f"{k}={v}" for k, v in motivos.items()) + "\n")

    print(f"\n[OK] {len(escolhidos)} e-mails salvos em '{args.destino}'.")
    if len(escolhidos) < args.limite:
        print(f"[AVISO] Só havia {len(escolhidos)} elegíveis (você pediu {args.limite}). "
              "Exporte mais rótulos ou complete com outra fonte.")


if __name__ == "__main__":
    main()
