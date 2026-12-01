# 01 — Baseline de autenticação do Windows

**Data da coleta:** 2026-12-01  
**Ambiente:** computador Windows do analista (identificação omitida)  
**Janela consultada:** últimas 24 horas, usando `Get-WinEvent` no log `Security`  
**Origem dos dados:** coleta local executada pelo responsável pelo laboratório. Nenhum evento bruto ou dado pessoal foi publicado neste repositório.

## Objetivo

Estabelecer uma linha de base inicial dos eventos de autenticação e entender quais tipos de logon aparecem com maior frequência no equipamento.

## Comandos e resultados observados

### 1. Contagem por Event ID

A primeira execução retornou:

| Event ID | Quantidade |
|---|---:|
| 4624 — Logon bem-sucedido | 202 |
| 4625 — Falha de logon | Não retornado |
| 4740 — Conta bloqueada | Não retornado |

A ausência de 4625 e 4740 nesta consulta significa apenas que nenhum registro desses IDs foi retornado para o log e período pesquisados. Não comprova ausência absoluta de falhas ou bloqueios em outros períodos, fontes ou equipamentos.

### 2. Distribuição por Logon Type

Em uma segunda execução, o agrupamento de eventos 4624 apresentou:

| Logon Type | Descrição | Quantidade |
|---|---|---:|
| 2 | Interactive | 6 |
| 5 | Service | 199 |

O tipo 5 indica que o Service Control Manager iniciou um serviço. O tipo 2 indica logon interativo local.

### 3. Contexto dos logons tipo 5

Na consulta seguinte, o agrupamento dos eventos tipo 5 retornou:

| Campo | Resultado | Quantidade |
|---|---|---:|
| Conta | AUTORIDADE NT\SISTEMA (NT AUTHORITY\SYSTEM) | 197 |
| Processo | C:\Windows\System32\services.exe | 197 |

O caminho `services.exe` corresponde ao Service Control Manager do Windows. A combinação de Logon Type 5, identidade SYSTEM e `services.exe` é consistente com o início de serviços do sistema.

## Configuração de auditoria

O comando `auditpol /get /subcategory:"Logon"` retornou:

```text
Logon: Êxito e Falha
```

Assim, a subcategoria de auditoria de Logon está configurada para registrar êxitos e falhas nesta máquina.

## Análise SOC

**Classificação preliminar:** comportamento esperado / baseline informacional.

**Justificativa:**
- A maioria dos registros 4624 analisados foi classificada como Logon Type 5.
- Os registros tipo 5 agrupados foram associados à conta interna SYSTEM.
- O processo indicado foi `C:\Windows\System32\services.exe`, componente esperado para iniciar e gerenciar serviços.
- Não foi apresentada evidência de autenticação malsucedida ou bloqueio de conta na primeira consulta.

**Limitações:**
- As consultas foram executadas em momentos diferentes, cada uma usando uma janela móvel de últimas 24 horas. Por isso, os totais variaram entre as execuções (202, 205 e 197 registros considerados nas diferentes etapas). Esses valores não devem ser somados nem tratados como uma única fotografia exata.
- A próxima coleta deve extrair os dados uma única vez para um conjunto consistente antes de calcular contagens e proporções.
- Esta análise cobre apenas o log Security do computador local e não substitui a análise de outros hosts, controladores de domínio, VPNs ou soluções centralizadas.
- O resultado é uma baseline inicial; não é um atestado de que o computador está livre de ameaças.

## Próximos passos

1. Extrair os eventos 4624 tipo 2 e revisar os campos de conta, processo, pacote de autenticação e horário.
2. Fazer uma coleta única e consistente dos eventos 4624, 4625 e 4740.
3. Investigar se há eventos 4625 em períodos adicionais, sem provocar tentativas de senha incorreta.
4. Comparar o resultado com os dados sintéticos do laboratório.
5. Validar as regras KQL e Sigma em ferramentas compatíveis.

## Referência técnica

- [Microsoft Learn — Event 4624: An account was successfully logged on](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)
- [Microsoft Learn — Audit Logon Events](https://learn.microsoft.com/windows/security/threat-protection/auditing/basic-audit-logon-events)

---

*Relatório produzido a partir dos resultados informados pelo responsável pelo laboratório. A captura de evidências em formato bruto e a validação em SIEM serão documentadas em etapas futuras.*
