# SOC Lab — Windows Log Analysis

Laboratório prático de **SOC / Blue Team** para estudar coleta, análise e correlação de eventos de autenticação do Windows.

> **Status:** estrutura inicial publicada e primeira coleta realizada em um computador Windows local. Os dados sintéticos são didáticos; novas coletas, análise detalhada e validação das detecções em Elastic/Sigma ainda serão executadas e documentadas.

## Objetivo

Investigar eventos de autenticação para responder perguntas comuns em uma triagem SOC:

- Há um volume incomum de falhas de logon?
- As tentativas estão concentradas em uma conta, host ou origem?
- Há um bloqueio de conta associado?
- Existe um logon bem-sucedido relacionado ao período?
- O comportamento pode ser explicado por erro de usuário, serviço com senha desatualizada ou outra causa legítima?

## Eventos do Windows

| Event ID | Significado | Principal uso na investigação |
|---|---|---|
| 4624 | Logon bem-sucedido | Identificar autenticações válidas e contexto da sessão |
| 4625 | Falha de logon | Investigar credenciais inválidas e tentativas repetidas |
| 4740 | Conta bloqueada | Identificar a conta bloqueada e o computador chamador |

A disponibilidade de IP, estação de origem e outros campos varia conforme o tipo de logon e o contexto de autenticação. No evento 4740, o campo relevante é **Caller Computer Name**; não se deve tratá-lo como endereço IP.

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
│   └── 03-investigation-playbook.md
└── reports/
    └── investigation-template.md
```

## Comece por aqui

1. Leia a [visão geral do laboratório](docs/01-lab-overview.md).
2. Entenda os [eventos e a coleta no Windows](docs/02-windows-event-collection.md).
3. Siga o [playbook de investigação](docs/03-investigation-playbook.md).
4. Analise os [eventos sintéticos](data/sample-auth-events.csv) e consulte o [dicionário dos dados](data/README.md).
5. Revise as consultas [KQL para Elastic](detections/elastic/failed-logons-kql.md) e as regras [Sigma](detections/sigma/).
6. Consulte a [primeira análise de baseline do Windows](reports/01-windows-authentication-baseline.md).\n7. Registre novas conclusões usando o [modelo de relatório](reports/investigation-template.md).

## Detecções incluídas

- **Regra base Sigma:** identifica um evento individual 4625.
- **Regra de correlação Sigma:** conta eventos 4625 por computador e conta-alvo em uma janela de cinco minutos, com limiar didático de dez ocorrências.
- **Consultas KQL e Threshold:** filtro para 4625 e configuração inicial de limiar 10/5m, sujeitos à validação do mapeamento de campos no Elastic.

A regra base identifica eventos individuais; a regra Sigma de correlação agrega ocorrências ao longo do tempo. O Elastic Threshold é uma implementação alternativa para contagem temporal. A conversão Sigma e a execução no SIEM ainda precisam ser testadas no ambiente de laboratório.

## Ambiente e segurança

- Use uma VM Windows sob seu controle e uma conta exclusiva para laboratório.
- Não execute testes em estações de terceiros ou ambientes de produção.
- Não publique logs reais, nomes de clientes, usuários, IPs internos ou outros dados sensíveis.
- Os endereços presentes no CSV são exemplos reservados para documentação; os registros são sintéticos.
- O limiar de detecção é ilustrativo e não deve ser adotado em produção sem análise de baseline, contexto e falsos positivos.

## Próximas etapas

- [ ] Preparar VM Windows e registrar configuração de auditoria.
- [ ] Gerar autenticações de teste autorizadas e coletar eventos reais sanitizados.
- [ ] Comparar os eventos coletados com os registros sintéticos.
- [ ] Validar as consultas e os campos no Elastic.
- [ ] Testar a conversão/execução das regras Sigma em backend compatível.
- [ ] Documentar resultados, limitações e ajustes.

## Referências técnicas

- [Microsoft — Event 4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)
- [Microsoft — Event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [Microsoft — Event 4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)
- [Sigma — Correlation Rules](https://sigmahq.io/docs/meta/correlations)\n- [Elastic — Threshold rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/threshold)

---

Projeto de estudo e portfólio. As evidências e conclusões serão acrescentadas conforme as etapas forem efetivamente executadas.
