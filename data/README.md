# Dados sintéticos — autenticação Windows

O arquivo `sample-auth-events.csv` contém eventos **inteiramente sintéticos**, criados para exercitar o raciocínio de triagem. Não foram exportados de uma máquina real.

## Esquema normalizado

| Campo | Descrição |
|---|---|
| TimeCreated | Data/hora em UTC, formato ISO 8601 |
| EventID | Identificador do evento |
| Computer | Computador que registrou o evento |
| TargetUser | Conta-alvo da autenticação ou do bloqueio |
| SourceAddress | Endereço de origem quando fornecido pelo evento |
| CallerComputer | Nome do computador chamador, usado no exemplo do evento 4740 |
| LogonType | Tipo de logon quando aplicável |
| Status | Código de falha quando aplicável |
| SubStatus | Código complementar quando aplicável |
| ScenarioNote | Observação narrativa do cenário sintético |

## Cenários representados

- Dez falhas 4625 para a conta fictícia `lab.user` em menos de cinco minutos.
- Um evento 4624 separado para a conta fictícia `lab.admin`.
- Um evento 4740 para `lab.user`, com `CallerComputer` preenchido com nome de máquina, não IP.
- Três falhas de logon de serviço para a conta fictícia `svc-backup`, cenário compatível também com credenciais armazenadas desatualizadas.

## Observações

- Os endereços `192.0.2.0/24` são reservados para documentação.
- Os campos foram normalizados para facilitar a leitura; não reproduzem integralmente a estrutura XML de um evento Windows.
- Códigos e sequências foram escolhidos para fins didáticos e não comprovam um ataque.
- O limiar de dez eventos em cinco minutos usado na regra de correlação é ilustrativo.
