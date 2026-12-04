"""
analisador_phishing_v2.py  -  Versão 2 (corrigida) do analisador de phishing.

A versão 1 (analisador_phishing.py) continua intacta. Esta versão mantém os MESMOS
pesos (+25 desalinhamento, +20 sem SPF, +20 sem DMARC, +45 URL maliciosa, +15
urgência no assunto) e os MESMOS limiares (>=30 suspeito, >=60 phishing). Mudam
apenas três pontos em que a v1 não seguia as especificações dos protocolos:

  1. SPF no domínio do envelope (RFC 7208): o SPF é definido para o domínio do
     MAIL FROM (Return-Path), não para o domínio do cabeçalho From. Se não houver
     Return-Path, usa-se o domínio do From (aproximação).
  2. Alinhamento relaxado (RFC 7489): compara o domínio ORGANIZACIONAL do From com
     o do Return-Path (ex.: bounce.linkedin.com alinha com linkedin.com), em vez de
     exigir igualdade exata de texto.
  3. Descoberta de política DMARC (RFC 7489): se não houver registro em
     _dmarc.<domínio do From>, consulta _dmarc.<domínio organizacional>.

Limitações mantidas (devem constar no TCC): a ferramenta verifica a EXISTÊNCIA dos
registros SPF/DMARC; não avalia se o IP de origem é autorizado pelo SPF, não valida
a assinatura DKIM e o "alinhamento" é uma aproximação (From x Return-Path).

Cada correção pode ser ligada/desligada em CORRECOES (usado na análise de ablação).

Dependências: pip install dnspython requests tldextract
Chave do VirusTotal: variável de ambiente VT_API_KEY (nunca escreva a chave no código).
"""
import base64
import email
import os
import re
import sys
from email import policy
from functools import lru_cache

import dns.exception
import dns.resolver
import requests

VIRUSTOTAL_API_KEY = os.environ.get("VT_API_KEY", "")

CORRECOES = {
    "spf_envelope": True,
    "alinhamento_relaxado": True,
    "dmarc_organizacional": True,
}

# ---------------------------------------------------------------------------
# Domínio organizacional (Public Suffix List via tldextract; heurística como reserva)
# ---------------------------------------------------------------------------
try:
    import tldextract
    _EXTRATOR = tldextract.TLDExtract(suffix_list_urls=())  # usa a lista embutida (offline)
except Exception:  # pragma: no cover
    _EXTRATOR = None

_SUFIXOS_2 = {"com.br", "org.br", "net.br", "gov.br", "edu.br", "co.uk", "org.uk",
              "ac.uk", "com.au", "co.jp", "com.ar", "com.mx", "co.za"}


def _organizacional_heuristica(dominio):
    partes = dominio.strip(".").split(".")
    if len(partes) >= 3 and ".".join(partes[-2:]) in _SUFIXOS_2:
        return ".".join(partes[-3:])
    return ".".join(partes[-2:]) if len(partes) >= 2 else dominio


@lru_cache(maxsize=None)
def dominio_organizacional(dominio):
    dominio = (dominio or "").lower().strip(".")
    if not dominio:
        return ""
    if _EXTRATOR is not None:
        try:
            ext = _EXTRATOR(dominio)
            if ext.domain and ext.suffix:
                return f"{ext.domain}.{ext.suffix}"
        except Exception:
            pass
    return _organizacional_heuristica(dominio)


# ---------------------------------------------------------------------------
# Módulo 1: parser RFC 5322 (igual à v1)
# ---------------------------------------------------------------------------
def extrair_cabecalhos_e_corpo(caminho_arquivo):
    try:
        with open(caminho_arquivo, 'rb') as f:
            msg = email.message_from_binary_file(f, policy=policy.default)
        from_header = msg.get('From', '')
        return_path = msg.get('Return-Path', '')
        subject = msg.get('Subject', '')
        from_email_match = re.search(r'[\w\.-]+@[\w\.-]+', from_header)
        return_path_match = re.search(r'[\w\.-]+@[\w\.-]+', return_path)
        from_email = from_email_match.group(0) if from_email_match else ""
        return_path_email = return_path_match.group(0) if return_path_match else ""
        corpo = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() in ['text/plain', 'text/html']:
                    try:
                        corpo += part.get_payload(decode=True).decode('utf-8', errors='ignore')
                    except Exception:
                        pass
        else:
            try:
                corpo = msg.get_payload(decode=True).decode('utf-8', errors='ignore')
            except Exception:
                corpo = str(msg.get_payload())
        return {'from_header': from_header, 'from_email': from_email,
                'return_path': return_path_email, 'subject': subject, 'corpo': corpo}
    except Exception as e:
        print(f"[ERRO] Falha ao ler o arquivo {caminho_arquivo}: {e}")
        return None


# ---------------------------------------------------------------------------
# Módulo 2: autenticação DNS (SPF e DMARC)
# ---------------------------------------------------------------------------
# Resolvedores tentados em ordem: Cloudflare, Google e, por último, o DNS do sistema.
# Cada um é tentado por UDP e, se falhar, por TCP (respostas TXT grandes, como as de
# amazonses.com e sendgrid.net, costumam falhar em roteadores domésticos).
RESOLVEDORES = [["1.1.1.1", "1.0.0.1"], ["8.8.8.8", "8.8.4.4"], None]
ERROS_DNS = {}  # domínio -> tipo de erro, quando NENHUMA tentativa deu resposta conclusiva


def consultar_dns_txt_robusto(dominio):
    """Devolve (registros_TXT, erro). Distingue AUSÊNCIA de registro (NXDOMAIN/NoAnswer,
    resposta conclusiva) de FALHA de consulta (timeout, SERVFAIL, etc.), que é repetida
    em outros resolvedores e por TCP antes de ser considerada inconclusiva."""
    ultimo_erro = "desconhecido"
    for servidores in RESOLVEDORES:
        for usar_tcp in (False, True):
            try:
                r = dns.resolver.Resolver(configure=(servidores is None))
                if servidores:
                    r.nameservers = list(servidores)
                r.timeout, r.lifetime = 4, 8
                respostas = r.resolve(dominio, 'TXT', tcp=usar_tcp)
                return tuple(str(rdata) for rdata in respostas), None
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return (), None  # ausência definitiva do registro
            except Exception as e:
                ultimo_erro = type(e).__name__
    return (), ultimo_erro


@lru_cache(maxsize=None)
def consultar_dns_txt(dominio):
    """Registros TXT do domínio (com cache). Falhas ficam registradas em ERROS_DNS."""
    registros, erro = consultar_dns_txt_robusto(dominio)
    if erro:
        ERROS_DNS[dominio] = erro
    return registros


def _achar_dmarc(dominio):
    for reg in consultar_dns_txt(f"_dmarc.{dominio}"):
        if "v=dmarc1" in reg.lower():
            return reg
    return None


def _politica_dmarc(registro, usou_dominio_organizacional):
    tags = {}
    for trecho in registro.replace('"', '').split(";"):
        if "=" in trecho:
            k, v = trecho.split("=", 1)
            tags[k.strip().lower()] = v.strip().lower()
    if usou_dominio_organizacional and "sp" in tags:
        return tags["sp"]
    return tags.get("p", "ausente")


def verificar_autenticacao_dns(dominio_from, dominio_return_path):
    resultado = {
        'spf_existente': False,
        'dmarc_existente': False,
        'dmarc_politica': 'ausente',
        'alinhamento_dominio': True,
        'spf_dominio_consultado': '',
        'dmarc_dominio_consultado': '',
    }
    if not dominio_from:
        return resultado
    dominio_from = dominio_from.lower()
    dominio_return_path = (dominio_return_path or "").lower()

    # 1. Alinhamento (From x Return-Path)
    if dominio_return_path:
        if CORRECOES["alinhamento_relaxado"]:
            alinhado = dominio_organizacional(dominio_from) == dominio_organizacional(dominio_return_path)
        else:
            alinhado = dominio_from == dominio_return_path
        resultado['alinhamento_dominio'] = alinhado

    # 2. SPF: no domínio do envelope (Return-Path); se ausente, no From
    if CORRECOES["spf_envelope"] and dominio_return_path:
        dominio_spf = dominio_return_path
    else:
        dominio_spf = dominio_from
    resultado['spf_dominio_consultado'] = dominio_spf
    for reg in consultar_dns_txt(dominio_spf):
        if "v=spf1" in reg.lower():
            resultado['spf_existente'] = True
            break

    # 3. DMARC: _dmarc.<From>; se não houver, _dmarc.<domínio organizacional>
    registro = _achar_dmarc(dominio_from)
    resultado['dmarc_dominio_consultado'] = dominio_from
    usou_org = False
    if registro is None and CORRECOES["dmarc_organizacional"]:
        org = dominio_organizacional(dominio_from)
        if org and org != dominio_from:
            registro = _achar_dmarc(org)
            usou_org = registro is not None
            if usou_org:
                resultado['dmarc_dominio_consultado'] = org
    if registro is not None:
        resultado['dmarc_existente'] = True
        resultado['dmarc_politica'] = _politica_dmarc(registro, usou_org)
    return resultado


# ---------------------------------------------------------------------------
# Módulo 3: URLs e VirusTotal (igual à v1; chave só por variável de ambiente)
# ---------------------------------------------------------------------------
def extrair_e_analisar_urls(corpo):
    padrao_url = r'https?://[^\s<>"]+|www\.[^\s<>"]+'
    urls_encontradas = list(set(re.findall(padrao_url, corpo)))
    urls_maliciosas = 0
    if not VIRUSTOTAL_API_KEY:
        return len(urls_encontradas), 0
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}
    for url in urls_encontradas[:3]:  # limite de 3 URLs por e-mail (cota gratuita)
        try:
            url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
            resposta = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}",
                                    headers=headers, timeout=5)
            if resposta.status_code == 200:
                stats = resposta.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                if stats.get('malicious', 0) > 0:
                    urls_maliciosas += 1
        except Exception:
            pass
    return len(urls_encontradas), urls_maliciosas


# ---------------------------------------------------------------------------
# Módulo 4: escore de risco (pesos e limiares IGUAIS aos da v1)
# ---------------------------------------------------------------------------
def calcular_escore_risco(dados_email, auth_dns, qtd_urls, urls_maliciosas):
    escore = 0
    evidencias = []
    if not auth_dns['alinhamento_dominio']:
        escore += 25
        evidencias.append("[ALERTA] Desalinhamento entre o domínio do remetente (From) e o Return-Path.")
    if not auth_dns['spf_existente']:
        escore += 20
        evidencias.append("[AVISO] Domínio do envelope não possui registro SPF publicado no DNS.")
    if not auth_dns['dmarc_existente']:
        escore += 20
        evidencias.append("[AVISO] Domínio do remetente não possui política DMARC configurada.")
    if urls_maliciosas > 0:
        escore += 45
        evidencias.append(f"[PERIGO] Identificada(s) {urls_maliciosas} URL(s) maliciosa(s) via VirusTotal.")
    assunto = dados_email['subject'].lower()
    palavras_urgencia = ['urgente', 'bloqueio', 'suspensão', 'senha',
                         'recadastramento', 'verifique', 'banco']
    if any(p in assunto for p in palavras_urgencia):
        escore += 15
        evidencias.append("[ALERTA] Assunto contém termos comuns de Engenharia Social/Urgência.")
    if escore >= 60:
        classificacao = "PHISHING"
    elif escore >= 30:
        classificacao = "SUSPEITO"
    else:
        classificacao = "LEGÍTIMO"
    return escore, classificacao, evidencias


def analisar_mensagem_eml(caminho_arquivo):
    print("=" * 70)
    print(f" ANALISANDO MENSAGEM (v2): {os.path.basename(caminho_arquivo)}")
    print("=" * 70)
    dados = extrair_cabecalhos_e_corpo(caminho_arquivo)
    if not dados:
        return
    from_domain = dados['from_email'].split('@')[-1] if '@' in dados['from_email'] else ""
    return_domain = dados['return_path'].split('@')[-1] if '@' in dados['return_path'] else ""
    print(f"De (From):      {dados['from_header']}")
    print(f"Return-Path:    {dados['return_path']}")
    print(f"Assunto:        {dados['subject']}")
    print("-" * 70)
    auth = verificar_autenticacao_dns(from_domain, return_domain)
    print(f"[DNS] SPF publicado ({auth['spf_dominio_consultado']}): {'SIM' if auth['spf_existente'] else 'NÃO'}")
    print(f"[DNS] DMARC publicado ({auth['dmarc_dominio_consultado']}): "
          f"{'SIM' if auth['dmarc_existente'] else 'NÃO'} (política: {auth['dmarc_politica']})")
    print(f"[DNS] Alinhamento de domínio: {'CORRETO' if auth['alinhamento_dominio'] else 'FALHA (POSSÍVEL SPOOFING)'}")
    total_urls, urls_mal = extrair_e_analisar_urls(dados['corpo'])
    print(f"[URL] Total de links no corpo: {total_urls}")
    print(f"[URL] Links maliciosos (VT):   {urls_mal}")
    escore, classe, evidencias = calcular_escore_risco(dados, auth, total_urls, urls_mal)
    print("-" * 70)
    print(f"PONTUAÇÃO DE RISCO (SCORE): {escore} / 100")
    print(f"CLASSIFICAÇÃO FINAL: >>> {classe} <<<")
    print("-" * 70)
    print("EVIDÊNCIAS ENCONTRADAS:")
    for ev in evidencias or ["Nenhuma anomalia crítica detectada."]:
        print(f" - {ev}")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("\n[USO] python analisador_phishing_v2.py <arquivo.eml>\n")
    else:
        analisar_mensagem_eml(sys.argv[1])
