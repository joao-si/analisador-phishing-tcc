"""
Diagnóstico do dataset: mostra, para cada pasta, quantos .eml têm cabeçalhos
de verdade. Rode ANTES de avaliar a ferramenta.

Uso:
    python diagnostico_dataset.py                 (usa dataset/phishing e dataset/legitimos)
    python diagnostico_dataset.py pasta1 pasta2   (outras pastas)
"""
import glob
import os
import statistics
import sys
from email import policy
from email.parser import BytesParser


def diagnosticar(pasta):
    arquivos = sorted(glob.glob(os.path.join(pasta, "*.eml")))
    total = len(arquivos)
    tamanhos = []
    com_from = com_return = com_received = com_auth = com_dominio = 0
    dominios = set()
    sem_remetente = []

    for arq in arquivos:
        tamanhos.append(os.path.getsize(arq))
        with open(arq, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f, headersonly=True)
        origem = str(msg.get("From", "") or "")
        if origem:
            com_from += 1
        if "@" in origem:
            com_dominio += 1
            dominios.add(origem.split("@")[-1].strip(" >").lower())
        else:
            sem_remetente.append(os.path.basename(arq))
        if msg.get("Return-Path"):
            com_return += 1
        if msg.get_all("Received"):
            com_received += 1
        if msg.get("Authentication-Results"):
            com_auth += 1

    print(f"\n=== {pasta} ===")
    print(f"Arquivos .eml:                 {total}")
    if not total:
        return
    print(f"Tamanho (bytes) mín/mediana/máx: {min(tamanhos)} / {int(statistics.median(tamanhos))} / {max(tamanhos)}")
    print(f"Com cabeçalho From:            {com_from}")
    print(f"Com domínio no From (@):       {com_dominio}")
    print(f"Com Return-Path:               {com_return}")
    print(f"Com Received (rota real):      {com_received}")
    print(f"Com Authentication-Results:    {com_auth}")
    print(f"Domínios distintos no From:    {len(dominios)}")
    if com_dominio < total:
        print(f"[ATENÇÃO] {total - com_dominio} arquivos não têm remetente analisável:")
        print("          " + " ".join(sem_remetente))
        print("          (para trocá-los: python baixar_phishing_pot.py --excluir nome1.eml nome2.eml ...)")
    if len(dominios) < max(5, total // 50):
        print("[ATENÇÃO] Pouquíssima variedade de remetentes: o conjunto pode ser repetitivo/sintético.")


if __name__ == "__main__":
    pastas = sys.argv[1:] or [os.path.join("dataset", "phishing"), os.path.join("dataset", "legitimos")]
    for p in pastas:
        diagnosticar(p)
