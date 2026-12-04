# Analisador de phishing por cabeçalhos, DNS e inteligência de ameaças

Código-fonte, scripts de avaliação e resultados do Trabalho de Conclusão de Curso
**"Sistema automatizado de triagem e análise forense de phishing baseado em validação ativa de
protocolos de autenticação DNS e inteligência de ameaças"** (Engenharia da Computação,
Universidade Veiga de Almeida, 2026).

A ferramenta lê mensagens `.eml` (RFC 5322), consulta no DNS a **existência** dos registros SPF e
DMARC, compara os domínios do `From` e do `Return-Path`, consulta a reputação das URLs no
VirusTotal (opcional) e soma tudo em um escore de risco ponderado.

## O que a ferramenta faz e o que NÃO faz

| Faz | Não faz |
|---|---|
| Extrai `From`, `Return-Path`, `Subject` e corpo | **Não avalia** se o IP de origem é autorizado pelo SPF |
| Consulta registros TXT de SPF e DMARC no DNS | **Não valida** a assinatura criptográfica DKIM |
| Compara domínios organizacionais (From x Return-Path) | O "alinhamento" é uma aproximação, não o alinhamento DMARC completo |
| Consulta URLs já conhecidas no VirusTotal (até 3 por e-mail) | Não envia URLs novas para análise e não analisa anexos |

## Escore (pesos iguais na v1 e na v2)

| Evidência | Pontos |
|---|---|
| URL maliciosa no VirusTotal (qualquer detecção) | +45 |
| Desalinhamento From x Return-Path | +25 |
| Sem registro SPF | +20 |
| Sem registro DMARC | +20 |
| Termos de urgência no assunto | +15 |

Classificação: 0–29 legítimo, 30–59 suspeito, 60 ou mais phishing. O escore é cumulativo (máximo
teórico de 125). Na avaliação, escore ≥ 30 conta como detecção; os resultados também são
apresentados com limiar ≥ 60.

## Versões

- `analisador_phishing.py` — **v1**, versão original.
- `analisador_phishing_v2.py` — **v2**, mesmos pesos e limiares, com três correções de conformidade:
  SPF no domínio do envelope (RFC 7208), alinhamento relaxado pelo domínio organizacional e
  descoberta de política DMARC no domínio organizacional (RFC 7489). Também usa consulta DNS
  robusta (Cloudflare, Google e DNS do sistema, por UDP e TCP).
- `avaliar_versoes.py` — avalia v1, v2 e as variantes de ablação sobre o mesmo dataset e a mesma
  captura de DNS.

## Instalação

```
pip install -r requirements.txt
```

Python 3.10 ou superior. Chave do VirusTotal (opcional), **somente por variável de ambiente**:

```
set VT_API_KEY=sua_chave          (Windows)
export VT_API_KEY=sua_chave       (Linux/macOS)
```

Nunca coloque a chave no código. A conta gratuita permite 4 consultas por minuto.

## Uso

Análise de um e-mail:

```
python analisador_phishing_v2.py caminho/mensagem.eml
```

Avaliação completa (compara as 5 versões):

```
python avaliar_versoes.py --todas
```

Piloto com 3 e-mails por pasta: `python avaliar_versoes.py --todas --limite 3`.
Com VirusTotal (uma versão, poucas amostras):
`python avaliar_versoes.py --versao v2 --vt --limite 50 --saida resultados_v2_vt.csv`.
Reaproveitando resultados do VirusTotal já obtidos: opção `--vt-cache arquivo.csv`.

## Dataset (não distribuído neste repositório)

A estrutura esperada é `dataset/phishing/*.eml` e `dataset/legitimos/*.eml`.

- **Phishing (500):** amostra aleatória (semente 42) do repositório público
  [Phishing Pot](https://github.com/rf-peixoto/phishing_pot). O total, a data do download e a lista
  sorteada estão em `amostras/amostra_phishing_pot.txt`; arquivos descartados em
  `amostras/excluidos_phishing_pot.json`. Script: `baixar_phishing_pot.py`.
- **Legítimos (500):** amostra aleatória (semente 42) de mensagens recebidas pelo autor (exportação
  do Gmail), convertidas com `mbox_para_eml.py`. **Não são publicadas**, por conterem dados pessoais
  do autor e de terceiros.
- `diagnostico_dataset.py` confere se os arquivos têm remetente, Return-Path e cabeçalhos reais.

Para reproduzir com outros dados legítimos, coloque os seus próprios `.eml` em `dataset/legitimos`.

## Resultados (500 phishing + 500 legítimos, sem VirusTotal, limiar ≥ 30)

| Versão | VP | FP | VN | FN | Acurácia | Precisão | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| v1 | 241 | 69 | 431 | 259 | 67,20% | 77,74% | 48,20% | 59,51% |
| v2 | 261 | 5 | 495 | 239 | 75,60% | 98,12% | 52,20% | 68,15% |

O comparativo completo (inclusive as variantes de ablação e o limiar ≥ 60) está em `resultados/comparativo_versoes.csv`.
Os resultados por e-mail dos legítimos listam remetentes da caixa de entrada do autor e podem ser fornecidos à banca mediante solicitação.

## Limitações

- O dataset legítimo vem de uma única caixa de entrada e se concentra em poucos remetentes.
- A verificação de SPF/DMARC confere a existência do registro; um remetente forjado em nome de um
  domínio bem configurado não é detectado.
- Consultas DNS inconclusivas são tratadas como registro ausente e listadas nos arquivos `erros_dns_*.csv`.
- A consulta ao VirusTotal usa no máximo 3 URLs por e-mail, escolhidas em ordem não determinística
  na v1 e na v2, e só encontra URLs já conhecidas pelo serviço.
- O DNS é consultado na data da avaliação, não na data de envio de cada e-mail.
- Pesos e limiares não foram ajustados após a avaliação com os dados reais; a v2 corrige apenas pontos em que a v1 não seguia as especificações dos protocolos.

## Segurança

Os arquivos de phishing são mensagens reais e podem conter links e anexos maliciosos. Não os abra em
um cliente de e-mail. O antivírus pode removê-los. As ferramentas deste repositório só leem o texto
das mensagens e não acessam os links (exceto a consulta de reputação ao VirusTotal).

## Declaração de uso de inteligência artificial

Ver a seção correspondente do TCC.

## Licença

MIT (ver arquivo `LICENSE`).
