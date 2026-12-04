"""
avaliar_versoes.py  -  Avalia as versões do analisador sobre o dataset.

Versões:
  v1              analisador_phishing.py (original, intacto)
  so-spf          v2 só com a correção do SPF no domínio do envelope
  so-alinhamento  v2 só com o alinhamento relaxado (domínio organizacional)
  so-dmarc        v2 só com a descoberta de DMARC no domínio organizacional
  v2              v2 com as três correções

Todas as versões usam EXATAMENTE as mesmas consultas DNS (uma única captura,
compartilhada), então a comparação é justa. Pesos e limiares são os mesmos.

Uso (na pasta TCC_Phishing):
    python avaliar_versoes.py --todas                      (compara as 5 versões)
    python avaliar_versoes.py --versao v2                  (só uma versão)
    python avaliar_versoes.py --todas --limite 3           (piloto: 3 e-mails por pasta)
    python avaliar_versoes.py --versao v2 --vt --limite 50 (com VirusTotal, só 1 versão)

Saídas: resultados_<versao>.csv (um por versão) e comparativo_versoes.csv (--todas).
VirusTotal: use a variável de ambiente VT_API_KEY e a opção --vt.
"""
import argparse
import csv
import glob
import importlib
import os
import time

DNS_CACHE = {}
ERROS_DNS = {}
ORDEM = ["v1", "so-spf", "so-alinhamento", "so-dmarc", "v2"]
DESCRICAO = {
    "v1": "v1 (original)",
    "so-spf": "v2: só SPF no envelope",
    "so-alinhamento": "v2: só alinhamento relaxado",
    "so-dmarc": "v2: só DMARC organizacional",
    "v2": "v2 (3 correções)",
}
CONFIG_V2 = {
    "v2": {"spf_envelope": True, "alinhamento_relaxado": True, "dmarc_organizacional": True},
    "so-spf": {"spf_envelope": True, "alinhamento_relaxado": False, "dmarc_organizacional": False},
    "so-alinhamento": {"spf_envelope": False, "alinhamento_relaxado": True, "dmarc_organizacional": False},
    "so-dmarc": {"spf_envelope": False, "alinhamento_relaxado": False, "dmarc_organizacional": True},
}


def dominio_de(endereco):
    return endereco.split("@")[-1].lower() if "@" in endereco else ""


def carregar_modulo(versao):
    nome = "analisador_phishing" if versao == "v1" else "analisador_phishing_v2"
    try:
        modulo = importlib.import_module(nome)
    except ModuleNotFoundError as e:
        raise SystemExit(f"Não encontrei '{nome}.py' (ou uma biblioteca dele): {e}. "
                         "Confira se o arquivo está na pasta e se rodou: pip install dnspython requests tldextract")
    base = importlib.import_module("analisador_phishing_v2")  # camada de DNS robusta, igual para todas as versões

    def compartilhada(dominio):
        if dominio not in DNS_CACHE:
            registros, erro = base.consultar_dns_txt_robusto(dominio)
            DNS_CACHE[dominio] = registros
            if erro:
                ERROS_DNS[dominio] = erro
        return list(DNS_CACHE[dominio])

    modulo.consultar_dns_txt = compartilhada
    if versao != "v1":
        modulo.CORRECOES.update(CONFIG_V2[versao])
    return modulo


def ligar_virustotal(modulo, usar_vt):
    modulo.VIRUSTOTAL_API_KEY = os.environ.get("VT_API_KEY", "") if usar_vt else ""
    if not modulo.VIRUSTOTAL_API_KEY:
        return
    original_get = modulo.requests.get
    ultimo = [0.0]

    def get_limitado(*a, **k):  # cota gratuita: 4 consultas por minuto
        espera = 16 - (time.time() - ultimo[0])
        if espera > 0:
            time.sleep(espera)
        resposta = original_get(*a, **k)
        ultimo[0] = time.time()
        return resposta

    modulo.requests.get = get_limitado


def processar_pasta(modulo, pasta, rotulo, limite, vt_cache=None):
    arquivos = sorted(glob.glob(os.path.join(pasta, "*.eml")))
    if limite:
        arquivos = arquivos[:limite]
    linhas, cache_auth = [], {}
    for arq in arquivos:
        dados = modulo.extrair_cabecalhos_e_corpo(arq)
        linha = {"arquivo": os.path.basename(arq), "rotulo_real": rotulo}
        if not dados or not dominio_de(dados["from_email"]):
            linha["status"] = "SEM_REMETENTE"
            linhas.append(linha)
            continue
        dom_from, dom_ret = dominio_de(dados["from_email"]), dominio_de(dados["return_path"])
        chave = (dom_from, dom_ret)
        if chave not in cache_auth:
            cache_auth[chave] = modulo.verificar_autenticacao_dns(dom_from, dom_ret)
        auth = cache_auth[chave]
        qtd_urls, urls_mal = modulo.extrair_e_analisar_urls(dados["corpo"])
        if vt_cache is not None and os.path.basename(arq) in vt_cache:
            urls_mal = vt_cache[os.path.basename(arq)]  # resultado do VirusTotal já obtido
        escore, classe, evid = modulo.calcular_escore_risco(dados, auth, qtd_urls, urls_mal)
        linha.update({
            "status": "OK", "dominio_from": dom_from, "dominio_return_path": dom_ret,
            "spf_dominio_consultado": auth.get("spf_dominio_consultado", dom_from),
            "spf_publicado": auth["spf_existente"], "dmarc_publicado": auth["dmarc_existente"],
            "dmarc_politica": auth["dmarc_politica"], "alinhado": auth["alinhamento_dominio"],
            "urls": qtd_urls, "urls_maliciosas": urls_mal, "escore": escore,
            "classificacao": classe, "evidencias": " | ".join(evid),
        })
        linhas.append(linha)
    return linhas


def metricas(linhas, limiar):
    vp = fp = vn = fn = 0
    for l in linhas:
        if l["status"] != "OK":
            continue
        real_pos, pred_pos = l["rotulo_real"] == "phishing", l["escore"] >= limiar
        if real_pos and pred_pos:
            vp += 1
        elif real_pos:
            fn += 1
        elif pred_pos:
            fp += 1
        else:
            vn += 1
    n = vp + fp + vn + fn
    pct = lambda a, b: a / b * 100 if b else 0.0
    prec, rec = pct(vp, vp + fp), pct(vp, vp + fn)
    return {"limiar": limiar, "VP": vp, "FP": fp, "VN": vn, "FN": fn, "avaliados": n,
            "acuracia": pct(vp + vn, n), "precisao": prec, "recall": rec,
            "f1": (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0,
            "taxa_fp": pct(fp, fp + vn)}


CAMPOS = ["arquivo", "rotulo_real", "status", "dominio_from", "dominio_return_path",
          "spf_dominio_consultado", "spf_publicado", "dmarc_publicado", "dmarc_politica",
          "alinhado", "urls", "urls_maliciosas", "escore", "classificacao", "evidencias"]


def salvar_csv(caminho, linhas):
    with open(caminho, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=CAMPOS, delimiter=";", extrasaction="ignore")
        w.writeheader()
        w.writerows(linhas)


def imprimir_matriz(m):
    print(f"\n--- Limiar: escore >= {m['limiar']} ({m['avaliados']} e-mails avaliados) ---")
    print(f"| VP: {m['VP']:<5} | FP: {m['FP']:<5} |")
    print(f"| FN: {m['FN']:<5} | VN: {m['VN']:<5} |")
    print(f"Acurácia: {m['acuracia']:.2f}% | Precisão: {m['precisao']:.2f}% | "
          f"Recall: {m['recall']:.2f}% | F1: {m['f1']:.2f}% | Taxa de FP: {m['taxa_fp']:.2f}%")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--versao", choices=ORDEM, default="v2")
    ap.add_argument("--todas", action="store_true", help="roda as 5 versões e compara")
    ap.add_argument("--phishing", default=os.path.join("dataset", "phishing"))
    ap.add_argument("--legitimos", default=os.path.join("dataset", "legitimos"))
    ap.add_argument("--limite", type=int, default=0, help="máx. de e-mails por pasta (0 = todos)")
    ap.add_argument("--vt", action="store_true", help="liga o VirusTotal (VT_API_KEY); só com uma versão")
    ap.add_argument("--saida", default="", help="nome do CSV (só para uma versão)")
    ap.add_argument("--vt-cache", default="", help="CSV de uma execução anterior com VirusTotal: reaproveita "
                    "urls_maliciosas (sem consultar a API de novo)")
    args = ap.parse_args()

    if args.todas and args.vt:
        raise SystemExit("Use --vt com uma versão só (ex.: --versao v2): a cota gratuita não comporta 5 execuções.")

    vt_cache = None
    if args.vt_cache:
        with open(args.vt_cache, newline="", encoding="utf-8-sig") as f:
            vt_cache = {r["arquivo"]: int(r["urls_maliciosas"] or 0) for r in csv.DictReader(f, delimiter=";")}
        print(f"[CONFIG] VirusTotal: resultados reaproveitados de {args.vt_cache} ({len(vt_cache)} e-mails)")

    versoes = ORDEM if args.todas else [args.versao]
    comparativo = []
    for v in versoes:
        print(f"\n{'=' * 70}\n VERSÃO: {DESCRICAO[v]}\n{'=' * 70}")
        modulo = carregar_modulo(v)
        ligar_virustotal(modulo, args.vt)
        if v != "v1":
            metodo = "Public Suffix List (tldextract)" if getattr(modulo, "_EXTRATOR", None) else \
                "heurística interna (instale: pip install tldextract)"
            print(f"[CONFIG] Domínio organizacional via: {metodo}")
        print(f"[CONFIG] VirusTotal: {'LIGADO' if modulo.VIRUSTOTAL_API_KEY else 'DESLIGADO'}"
              + (" | consultas DNS compartilhadas entre as versões" if args.todas else ""))
        linhas = processar_pasta(modulo, args.phishing, "phishing", args.limite, vt_cache)
        linhas += processar_pasta(modulo, args.legitimos, "legitimo", args.limite, vt_cache)
        saida = args.saida if (args.saida and not args.todas) else f"resultados_{v}.csv"
        salvar_csv(saida, linhas)
        sem = {r: sum(1 for l in linhas if l["rotulo_real"] == r and l["status"] != "OK")
               for r in ("phishing", "legitimo")}
        print(f"Excluídos por falta de remetente -> phishing: {sem['phishing']} | legítimos: {sem['legitimo']}")
        for limiar in (30, 60):
            m = metricas(linhas, limiar)
            imprimir_matriz(m)
            comparativo.append((v, m))
        print(f"\nResultado por e-mail salvo em: {saida}")

    print(f"\n[DNS] Domínios com consulta inconclusiva após todas as tentativas: {len(ERROS_DNS)}")
    if ERROS_DNS:
        arq_erros = "erros_dns_todas.csv" if args.todas else f"erros_dns_{args.versao}.csv"
        with open(arq_erros, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["dominio", "erro"])
            w.writerows(sorted(ERROS_DNS.items()))
        print(f"      (lista em {arq_erros}; nesses casos o registro é tratado como ausente)")

    if args.todas:
        print(f"\n{'=' * 70}\n COMPARATIVO ENTRE AS VERSÕES\n{'=' * 70}")
        cab = f"{'Versão':<30}{'Lim':>4}{'VP':>5}{'FP':>5}{'VN':>5}{'FN':>5}{'Acur%':>8}{'Prec%':>8}{'Rec%':>8}{'F1%':>8}{'TxFP%':>8}"
        print(cab)
        for v, m in comparativo:
            print(f"{DESCRICAO[v]:<30}{m['limiar']:>4}{m['VP']:>5}{m['FP']:>5}{m['VN']:>5}{m['FN']:>5}"
                  f"{m['acuracia']:>8.2f}{m['precisao']:>8.2f}{m['recall']:>8.2f}{m['f1']:>8.2f}{m['taxa_fp']:>8.2f}")
        with open("comparativo_versoes.csv", "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow(["versao", "limiar", "VP", "FP", "VN", "FN", "acuracia", "precisao", "recall", "f1", "taxa_fp"])
            for v, m in comparativo:
                w.writerow([DESCRICAO[v], m["limiar"], m["VP"], m["FP"], m["VN"], m["FN"],
                            f"{m['acuracia']:.2f}", f"{m['precisao']:.2f}", f"{m['recall']:.2f}",
                            f"{m['f1']:.2f}", f"{m['taxa_fp']:.2f}"])
        print("\nComparativo salvo em: comparativo_versoes.csv")


if __name__ == "__main__":
    main()
