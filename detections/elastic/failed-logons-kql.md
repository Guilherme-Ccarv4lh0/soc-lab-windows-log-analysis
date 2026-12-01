# Elastic — investigação e detecção de falhas de logon 4625

## Objetivo

Identificar falhas de autenticação Windows e criar uma regra de limiar para alertar quando a mesma conta-alvo acumular **10 ou mais eventos 4625 no mesmo computador em uma janela de cinco minutos**.

O limiar é um ponto de partida didático. Deve ser ajustado após observar o comportamento normal do ambiente.

## 1. Consulta base no Discover

Com ECS e Winlogbeat, comece por:

```kql
event.code: "4625"
```

O campo `event.code` é o identificador do evento Windows no ECS. Caso sua integração não o preencha, confira o documento no Discover e use o campo realmente indexado.

## 2. Consultas de investigação

### Uma conta-alvo específica

```kql
event.code: "4625" and winlog.event_data.TargetUserName: "lab.user"
```

### Falhas de logon de rede (Logon Type 3)

```kql
event.code: "4625" and winlog.event_data.LogonType: "3"
```

### Endereço de origem específico

```kql
event.code: "4625" and winlog.event_data.IpAddress: "192.0.2.44"
```

Os endereços no exemplo pertencem ao bloco reservado para documentação. Substitua por um valor presente no seu conjunto de dados de laboratório.

### Código de status específico

```kql
event.code: "4625" and winlog.event_data.Status: "0xc000006d"
```

Os valores de Status/SubStatus variam. Preserve a grafia observada no documento indexado e interprete o código com a documentação Microsoft; não trate todo 4625 como senha incorreta.

## 3. Regra Threshold no Elastic Security

**Importante:** KQL filtra documentos; ele não realiza a contagem temporal por si só. Para gerar alerta por volume, crie uma regra do tipo **Threshold** no Elastic Security.

Configuração inicial sugerida:

| Campo na regra | Valor |
|---|---|
| Rule type | Threshold |
| Data view / índices | Índice ou data stream que contém os eventos Windows |
| Custom query (KQL) | `event.code: "4625"` |
| Group by | `winlog.computer_name`, `winlog.event_data.TargetDomainName`, `winlog.event_data.TargetUserName` |
| Threshold | 10 |
| Interval | 5 minutes |
| Additional look-back | `now-6m` como ponto de partida |
| Severity | Medium |
| Risk score | 47 |

O Elastic Threshold avalia a contagem de documentos que correspondem à consulta em cada execução. Cada combinação distinta dos campos **Group by** é avaliada separadamente. O exemplo oficial de Threshold usa intervalo de cinco minutos e busca iniciando em `now-6m`; ajuste a janela conforme a frequência da regra e a latência de ingestão do seu ambiente.

### Sobre os campos de agrupamento

Os campos `winlog.computer_name` e `winlog.event_data.*` são documentados pelo Winlogbeat. A integração ou pipeline utilizado pode normalizar os dados para outros campos, como `host.name`, `user.name` ou `user.domain`.

Antes de salvar a regra:
1. Abra um documento 4625 no Discover.
2. Confirme que os campos de computador, domínio e conta-alvo existem e são do tipo pesquisável (keyword).
3. Compare `winlog.event_data.TargetUserName` com o nome da conta que falhou — não use automaticamente o usuário do Subject, que pode ser a identidade que reportou a falha.
4. Se o mapeamento for diferente, substitua os campos Group by pelos equivalentes reais.

**Por que não agrupar por IP na regra principal?** Esta regra procura repetição contra a mesma conta-alvo no mesmo computador, inclusive quando o endereço de origem não está preenchido ou varia. Uma detecção de password spraying (uma origem tentando muitas contas) é um caso diferente e deve ser construída como regra complementar.

## 4. Lógica da detecção Sigma

A implementação Sigma utiliza duas regras:
- `windows-failed-logon-event.yml`: regra base que identifica cada evento 4625.
- `windows-multiple-failed-logons-correlation.yml`: correlação `event_count` que agrupa por computador, domínio e conta-alvo durante `5m` e dispara em `gte: 10`.

A regra de correlação referencia o nome `windows_failed_logon` da regra base. Ao converter Sigma, forneça ambas as regras ao backend/coleção. A opção `generate: true` solicita também a geração da consulta da regra base.

**Compatibilidade:** Sigma Correlations têm suporte dependente do backend e da versão. A publicação dos arquivos YAML não significa que a conversão ou execução já tenha sido validada no seu ambiente.

## 5. Escopo e limitações

- Detecta repetição por conta-alvo e computador; não é uma detecção completa de password spraying.
- O limiar 10/5m pode ser alto ou baixo conforme o ambiente, o tipo de conta e o fluxo de autenticação.
- Uma conta de serviço com senha antiga pode ultrapassar o limiar sem existir ataque.
- O evento 4625 é registrado no computador onde a tentativa de logon ocorreu. Investigações de contas de domínio podem exigir logs de controladores de domínio e outros servidores.
- IP, WorkstationName, Status, SubStatus e LogonType podem estar vazios ou variar conforme o cenário.
- Uma correspondência indica atividade que merece triagem; não confirma comprometimento.

## 6. Referências

- [Microsoft Learn — Event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [Elastic — Threshold rules](https://www.elastic.co/docs/solutions/security/detect-and-alert/threshold)
- [Elastic — Winlogbeat exported fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-winlog)
- [Elastic — ECS fields](https://www.elastic.co/docs/reference/beats/winlogbeat/exported-fields-ecs)
- [SigmaHQ — Correlations](https://sigmahq.io/docs/meta/correlations)
