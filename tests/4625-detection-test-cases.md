# Testes da detecção Windows 4625

## Regra sob teste

- Agrupamento: computador + domínio-alvo + usuário-alvo.
- Janela: cinco minutos.
- Limiar: dez ou mais eventos 4625.
- Arquivo de fixtures: `4625-threshold-fixtures.csv`.
- Validador local: `validate_4625_threshold.py`.

Todos os registros do CSV são sintéticos. Não são eventos coletados do computador do analista nem devem ser carregados em um ambiente de produção.

## Matriz de cenários

| ID | Cenário | Eventos | Resultado esperado da regra | Interpretação da triagem |
|---|---|---:|---|---|
| T01 | Dez falhas para a mesma conta e host em menos de 5 min | 10 | Alertar | Suspeito; investigar origem e contexto |
| T02 | Nove falhas para a mesma conta e host | 9 | Não alertar | Abaixo do limiar |
| T03 | Dez falhas distribuídas entre duas contas (5 + 5) | 10 | Não alertar | Cada conta fica abaixo do limiar |
| T04 | Dez falhas da mesma conta divididas entre dois hosts (5 + 5) | 10 | Não alertar | Cada combinação conta/host fica abaixo do limiar |
| T05 | Serviço com senha armazenada desatualizada gera dez falhas | 10 | Alertar | Pode ser falso positivo; validar serviço e mudança de senha |
| T06 | Uma origem tenta uma senha em dez contas diferentes | 10 | Não alertar | Password spraying; exige regra complementar por origem/cardinalidade |
| T07 | Dez falhas para a mesma conta/host, vindas de origens distintas | 10 | Alertar | A regra agrega por conta/host; analisar a diversidade de IPs |
| T08 | Dez falhas da mesma conta/host distribuídas por mais de cinco minutos | 10 | Não alertar | Fora da janela de correlação |

## Executar os testes

Requer Python 3.10 ou superior. A validação usa apenas o CSV sintético:

```powershell
python .\tests\validate_4625_threshold.py
```

O resultado esperado é `PASS` nos oito cenários. O script calcula a maior quantidade de eventos dentro de uma janela móvel de cinco minutos para cada combinação de cenário, computador, domínio e conta-alvo.

## Critérios de aprovação

1. T01, T05 e T07 devem gerar correspondência.
2. T02, T03, T04, T06 e T08 não devem gerar correspondência nesta regra.
3. T05 deve ser classificado como alerta técnico com possível causa benigna após validação.
4. T06 demonstra uma lacuna intencional: esta regra não detecta password spraying.
5. Nenhum cenário sintético deve ser apresentado como evidência real.

## Observações para validação no SIEM

O validador Python verifica a lógica de contagem do laboratório; ele não testa a conversão Sigma nem a execução do Elastic Security. A validação no SIEM exige dados com os campos mapeados corretamente, importação/conversão da regra e observação do disparo real da regra Threshold.
