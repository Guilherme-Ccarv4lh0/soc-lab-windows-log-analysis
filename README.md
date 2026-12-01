# SOC Lab — Windows Log Analysis

Laboratório prático de **SOC / Blue Team** para estudar coleta, análise, correlação e detecção de eventos de autenticação do Windows.

> **Status:** primeira coleta e investigação local documentadas. A detecção 4625 possui regras, consultas e testes sintéticos publicados. A conversão Sigma e a execução operacional no Elastic ainda precisam ser validadas no ambiente de laboratório.

## Objetivos

- Analisar eventos de autenticação do Windows.
- Correlacionar falhas, logons e privilégios especiais.
- Identificar padrões anômalos sem confundir atividade legítima com incidentes.
- Construir regras Sigma e consultas KQL.
- Documentar metodologia, evidências, falsos positivos e limitações.

## Eventos do Windows

| Event ID | Significado | Principal uso |
|---|---|---|
| 4624 | Logon bem-sucedido | Contextualizar sessões |
| 4625 | Falha de logon | Investigar credenciais inválidas e repetição de tentativas |
| 4648 | Uso de credenciais explícitas | Investigar processos e identidades envolvidas |
| 4672 | Privilégios especiais atribuídos | Contextualizar sessões privilegiadas |
| 4740 | Conta bloqueada | Correlacionar bloqueios e computador chamador |
| 4776 | Validação de credenciais NTLM | Investigar autenticação NTLM no computador autoritativo |

A disponibilidade dos campos depende do tipo de logon, fonte e configuração de auditoria. No evento 4740, **Caller Computer Name** é o nome do computador chamador, não um endereço IP.

## Estrutura do projeto

```text
.
├── data/
│   ├── README.md
│   └── sample-auth-events.csv
├── detections/
│   ├── elastic/
│   │   └── failed-logons-kql.md
│   └── sigma/
│       ├── windows-failed-logon-event.yml
│       └── windows-multiple-failed-logons-correlation.yml
├── docs/
│   ├── 01-lab-overview.md
│   ├── 02-windows-event-collection.md
│   ├── 03-investigation-playbook.md
│   └── 04-detection-engineering-4625.md
├── reports/
│   ├── 01-windows-authentication-baseline.md
│   └── investigation-template.md
└── tests/
    ├── 4625-detection-test-cases.md
    ├── 4625-threshold-fixtures.csv
    ├── README.md
    └── validate_4625_threshold.py
```

## Comece por aqui

1. Leia a [visão geral do laboratório](docs/01-lab-overview.md).
2. Entenda os [eventos e a coleta no Windows](docs/02-windows-event-collection.md).
3. Siga o [playbook de investigação](docs/03-investigation-playbook.md).
4. Consulte a [análise de baseline do Windows](reports/01-windows-authentication-baseline.md).
5. Estude a [detecção 4625](docs/04-detection-engineering-4625.md).
6. Revise as [consultas KQL e configuração Threshold](detections/elastic/failed-logons-kql.md) e as [regras Sigma](detections/sigma/).
7. Execute a [matriz de testes sintéticos](tests/4625-detection-test-cases.md).

## Detecções publicadas

- **Sigma — regra base:** identifica um evento individual 4625.
- **Sigma — correlação:** agrupa eventos 4625 por computador, domínio e conta-alvo, em janela de cinco minutos, com limiar de dez ocorrências.
- **Elastic — KQL:** consulta os eventos 4625 e seus campos para investigação.
- **Elastic — Threshold:** configuração inicial sugerida para alertar em 10 ou mais falhas por combinação de computador/domínio/conta-alvo.

A regra base identifica eventos individuais; a correlação Sigma e a regra Threshold realizam a contagem temporal. A conversão da regra Sigma e a execução no SIEM ainda não foram validadas no ambiente de laboratório.

## Testes

Os arquivos em `tests/` são inteiramente sintéticos e não geram tentativas de autenticação no Windows.

Para validar a lógica de contagem localmente, com Python 3.10 ou superior:

```powershell
python .\tests\validate_4625_threshold.py
```

O resultado esperado é PASS nos oito cenários. O script verifica a lógica do laboratório; não substitui a validação de parser Sigma nem a execução da regra Threshold no Elastic.

## Segurança e limitações

- Use uma VM ou computador de laboratório sob seu controle.
- Não provoque tentativas de senha incorreta em ambientes de terceiros ou produção.
- Não publique logs reais, nomes de clientes, usuários, SIDs, IPs internos ou outros dados sensíveis.
- Os endereços do CSV são exemplos reservados para documentação; os registros são sintéticos.
- O limiar 10/5m é ilustrativo e precisa de baseline e ajuste antes de uso em produção.
- Um alerta indica atividade para triagem; não confirma comprometimento.

## Referências técnicas

- [Microsoft — Event 4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)
- [Microsoft — Event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [Microsoft — Event 4648](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648)
- [Microsoft — Event 4672](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4672)
- [Microsoft — Event 4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)
- [Sigma — Correlation Rules](https://sigmahq.io/docs/meta/correlations)
- [Elastic — Threshold rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/threshold)
- [Elastic — Winlogbeat exported fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-winlog)

---

Projeto de estudo e portfólio. Evidências reais são coletadas em ambiente local, sanitizadas e claramente separadas dos dados sintéticos e dos testes ainda não executados em SIEM.
