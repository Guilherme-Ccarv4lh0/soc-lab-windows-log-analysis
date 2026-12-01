# Detection Engineering — Windows Event ID 4625

## Objetivo

Construir e testar uma detecção de volume para falhas de autenticação do Windows, sem confundir eventos individuais ou erros legítimos com um incidente confirmado.

## Hipótese de detecção

Alertar quando uma combinação de **computador + domínio-alvo + conta-alvo** acumular **10 ou mais eventos 4625 em cinco minutos**.

A lógica é apropriada como detecção inicial de repetição direcionada a uma conta. Ela não cobre todas as formas de brute force e não substitui uma regra específica para password spraying.

## Por que usar os campos-alvo

O evento 4625 tem campos Subject e Account For Which Logon Failed. Para esta regra, o agrupamento deve utilizar a conta cuja autenticação falhou (`TargetUserName` e `TargetDomainName`), não a identidade que reportou o evento (Subject). O evento também fornece Logon Type, Status, SubStatus e, quando disponíveis, origem e processo.

## Parâmetros iniciais

| Parâmetro | Valor | Justificativa |
|---|---|---|
| Event ID | 4625 | Falha de logon |
| Janela | 5 minutos | Detectar burst de tentativas |
| Limite | 10 eventos | Ponto de partida do laboratório |
| Agrupamento | ComputerName + TargetDomainName + TargetUserName | Evita juntar contas ou hosts distintos |
| Severidade | Média | Exige triagem; não confirma ataque |

## O que a detecção cobre

- Repetição de falhas contra a mesma conta no mesmo computador.
- Tentativas que chegam de um único ou de vários endereços de origem, desde que os eventos compartilhem a conta/host-alvo.
- Tentativas contra a mesma conta em um contexto curto, independentemente do status específico da falha.

## O que a detecção não cobre

- Password spraying distribuído entre muitas contas, quando cada conta recebe menos de dez falhas.
- Tentativas distribuídas entre vários computadores, se cada grupo ficar abaixo do limiar.
- Tentativas que não geram evento 4625 ou que não são coletadas.
- Falhas registradas em outro dispositivo, como servidor ou controlador de domínio, que não esteja incluído no data view pesquisado.

Uma regra complementar de password spraying pode agrupar por origem e exigir cardinalidade mínima de contas-alvo distintas. Essa regra deve ser desenhada e testada separadamente.

## Falsos positivos e triagem

| Situação | Por que dispara | Como investigar |
|---|---|---|
| Usuário digitando senha errada repetidamente | Dez falhas em curto intervalo | Confirmar contato com o usuário, horário e origem |
| Serviço/tarefa com senha antiga | Repetição automática de autenticação | Identificar serviço, tarefa, host e janela de alteração da senha |
| Aplicação com credencial armazenada | Tentativas automáticas após expiração de senha | Correlacionar processo, host e conta de serviço |
| Fluxo legítimo de bloqueio ou troca de senha | Tentativas repetidas por cliente antigo | Correlacionar 4740, Status/SubStatus e chamados de suporte |

## Interpretação de Status/SubStatus

O Event ID 4625 inclui códigos de falha. Alguns exemplos documentados pela Microsoft:
- `0xC0000064`: nome de usuário inexistente.
- `0xC000006A`: senha incorreta.
- `0xC0000234`: conta bloqueada.

Os códigos precisam ser avaliados conforme o evento e o contexto. Não se deve inferir força bruta apenas por um único status.

## Artefatos

- [Regra Sigma base](../detections/sigma/windows-failed-logon-event.yml)
- [Regra Sigma de correlação](../detections/sigma/windows-multiple-failed-logons-correlation.yml)
- [Consultas e regra Threshold do Elastic](../detections/elastic/failed-logons-kql.md)
- [Matriz de testes](../tests/4625-detection-test-cases.md)
- [Fixtures sintéticas](../tests/4625-threshold-fixtures.csv)
- [Validador Python](../tests/validate_4625_threshold.py)

## Critério de conclusão

A etapa será considerada concluída após:
1. O validador sintético passar em todos os cenários.
2. A regra Sigma ser validada por parser/conversor compatível, incluindo a referência da regra base.
3. O mapeamento de campos ser conferido em documentos 4625 reais/sanitizados no Elastic.
4. A regra Threshold ser criada e testada no Elastic com dados de laboratório.
5. Os falsos positivos e limitações serem documentados.

A publicação dos arquivos, por si só, não representa validação operacional em SIEM.
