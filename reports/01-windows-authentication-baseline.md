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


## 4. Investigação dos seis logons interativos (Logon Type 2)

Os seis eventos 4624 do tipo 2 apresentaram os seguintes campos agrupados:

| Campo | Resultado |
|---|---|
| Logon Process | `User32` |
| Authentication Package | `Negotiate` |
| Process Name | `C:\Windows\System32\svchost.exe` |
| Process ID | `0x938` (2360 em decimal) |
| Origem | `Localhost` |
| Elevated Token | Três ocorrências `%%1842` e três `%%1843` |

O campo Elevated Token representa se a sessão foi criada com token elevado/administrativo. Os códigos foram preservados na evidência tal como retornados pelo comando; o relatório não presume que uma sessão elevada, por si só, represente atividade indevida.

### Identificação do processo

A consulta `tasklist /svc /fi "PID eq 2360"` retornou:

| Campo | Resultado |
|---|---|
| Executável | `svchost.exe` |
| PID | `2360` |
| Serviço associado | `UserManager` |

A consulta via CIM retornou:

- Caminho: `C:\Windows\system32\svchost.exe`
- Linha de comando: `C:\Windows\system32\svchost.exe -k netsvcs -p -s UserManager`
- Parent PID: `292`
- Criação do processo: `18/11/2026 09:48:41`

A verificação com `Get-AuthenticodeSignature` retornou `Status = Valid`, com certificado cujo Subject é `CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`.

### Interpretação

A Microsoft documenta o serviço `UserManager` como componente do Windows que fornece recursos de runtime necessários à interação multiusuário. A documentação também descreve `svchost.exe` como processo genérico que hospeda serviços internos do Windows.

Os seguintes elementos são coerentes entre si:
- o caminho do executável está em `C:\Windows\System32`;
- a linha de comando identifica explicitamente o serviço `UserManager`;
- `tasklist /svc` associa o PID 2360 a esse serviço;
- a assinatura Authenticode foi verificada como válida e atribuída à Microsoft;
- os eventos 4624 apontam origem local (`Localhost`).

**Classificação desta hipótese:** comportamento compatível com componente legítimo do Windows; sem evidência de atividade maliciosa nos campos analisados.

Essa classificação é restrita aos seis eventos e ao processo examinado. Uma assinatura válida e um serviço legítimo não provam, isoladamente, que todo o equipamento esteja livre de comprometimento. Também não substituem a análise de conta-alvo, horário, Logon ID e eventos correlatos.

### Limitações e cautelas de correlação

- O PID do evento 4624 é apresentado em hexadecimal. A documentação Microsoft orienta convertê-lo para decimal para comparação com ferramentas de processos.
- A associação via `tasklist /svc` foi consultada no momento da investigação. PID é um identificador reutilizável; por isso, a correlação histórica deve considerar também horário de criação do processo, horário do evento e eventual encerramento/reutilização do PID.
- Os seis resultados não incluem conta-alvo, Logon ID ou horário individual; esses campos devem ser coletados numa próxima etapa para completar a análise.
- Os campos `%%1842` e `%%1843` foram mantidos como observados no output. A interpretação do campo Elevated Token deve ser validada com a renderização do evento no Event Viewer ou com a mensagem formatada do evento.

## Atualização da conclusão

Com a identificação de `UserManager`, a linha de comando e a assinatura válida do executável no caminho padrão, a hipótese mais provável para os seis logons tipo 2 examinados é uma atividade local relacionada a um serviço legítimo do Windows.

**Resultado:** nenhuma evidência suficiente para declarar incidente nos registros examinados. Manter a classificação como baseline informacional / comportamento esperado, sem extrapolar para uma conclusão geral sobre a segurança do equipamento.

## Referências adicionais

- [Microsoft Learn — Diretrizes de segurança para serviços do sistema: User Manager](https://learn.microsoft.com/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server)
- [Microsoft Learn — Programas de Serviço e Svchost.exe](https://learn.microsoft.com/pt-br/windows/win32/services/service-programs)
- [Microsoft Learn — Evento 4624 e campo Process ID](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)


## 5. Busca ampliada por falhas de autenticação (últimos sete dias)

Foi executada uma consulta adicional no log `Security`, filtrando o Event ID 4625 desde `(Get-Date).AddDays(-7)`.

**Resultado informado:** `Nenhuma falha 4625 encontrada nos últimos 7 dias.`

A subcategoria `Logon` havia sido consultada anteriormente com `auditpol /get /subcategory:"Logon"` e retornou `Êxito e Falha`.

### Interpretação

O resultado indica que a consulta não retornou eventos 4625 no log Security deste computador durante a janela pesquisada. Como a auditoria de Logon estava configurada para êxito e falha, não há evidência, nessa coleta, de tentativas malsucedidas registradas localmente no período.

Isso não permite concluir que não houve falhas de autenticação em outros dispositivos, controladores de domínio, serviços remotos ou períodos. A Microsoft documenta que os eventos de logon são gerados no computador onde a sessão é criada/tentativa de logon é processada; autenticações de contas de domínio também podem gerar eventos no controlador de domínio, dependendo da política de auditoria configurada.

**Classificação:** nenhuma falha 4625 observada na fonte local e janela consultadas. Resultado informacional, sem indicação de incidente a partir desta consulta.

### Próxima investigação

Para ampliar a visibilidade sem provocar falhas intencionais de senha, consultar:
- Evento 4648 — uso de credenciais explícitas.
- Evento 4672 — privilégios especiais atribuídos a uma nova sessão.
- Evento 4776 — validação de credenciais NTLM, quando aplicável e registrada na máquina que valida as credenciais.

Esses eventos têm finalidades diferentes e devem ser correlacionados com conta, horário, host, processo e contexto antes de qualquer conclusão.


## 6. Eventos de credenciais explícitas e privilégios especiais (últimos sete dias)

Foi executada uma consulta no log `Security` para os Event IDs 4648, 4672 e 4776, usando uma janela de sete dias.

**Resultado informado pelo responsável pelo laboratório:**

| Event ID | Quantidade retornada |
|---|---:|
| 4648 — Logon tentado com credenciais explícitas | 7 |
| 4672 — Privilégios especiais atribuídos a uma nova sessão | 1.327 |
| 4776 — Validação de credenciais NTLM | Não apareceu no agrupamento apresentado |

### Interpretação inicial

**Evento 4648 — 7 registros**

Registra uma tentativa de logon em que um processo especificou explicitamente as credenciais usadas. Isso pode ocorrer em tarefas agendadas, execução com `runas` ou outras operações administrativas. O evento, isoladamente, não confirma uso indevido de credenciais.

A análise deve considerar a conta solicitante, a conta cujas credenciais foram usadas, processo, servidor de destino, endereço de rede, horário e correlação com outros eventos.

**Evento 4672 — 1.327 registros**

Registra que uma nova sessão recebeu privilégios especiais. Esse evento pode ter volume elevado e é esperado para contas e serviços do sistema, incluindo sessões de Local System. A quantidade isolada não é indicador de comprometimento.

A investigação deve identificar quais contas receberam os privilégios e quais privilégios específicos foram atribuídos, dando atenção a contas não esperadas e privilégios sensíveis.

**Evento 4776 — não apresentado**

O resultado não incluiu linhas para o Event ID 4776. Esse evento registra validação de credenciais NTLM no computador que é autoritativo para a conta: para contas de domínio, normalmente o controlador de domínio; para contas locais, o próprio computador. Portanto, sua ausência no log local não permite concluir que não houve validações NTLM no domínio ou em outros equipamentos.

### Classificação preliminar

Os resultados 4648 e 4672 permanecem como **eventos informacionais pendentes de contextualização**. Nenhum deles deve ser classificado como incidente apenas pela contagem.

### Próxima etapa

Extrair campos relevantes dos sete eventos 4648 e agrupar os 1.327 eventos 4672 por tipo de conta e lista de privilégios, sem publicar nomes de usuários, domínios ou endereços IP. Correlacionar o Event ID 4672 pelo Subject Logon ID com o evento 4624 correspondente, quando disponível.


## 7. Identificação das contas associadas ao evento 4672

Uma segunda extração dos eventos 4672, com pseudonimização por SID, retornou:

| Identificador pseudonimizado | Classificação | Quantidade |
|---|---|---:|
| Conta-01 | SYSTEM (SID conhecido S-1-5-18) | 1.321 |
| Conta-02 | Outra conta (SID diferente de SYSTEM) | 7 |
| **Total nesta extração** | | **1.328** |

A Conta-02 recebeu o seguinte conjunto de privilégios:

- SeSecurityPrivilege
- SeTakeOwnershipPrivilege
- SeLoadDriverPrivilege
- SeBackupPrivilege
- SeRestorePrivilege
- SeDebugPrivilege
- SeSystemEnvironmentPrivilege
- SeImpersonatePrivilege
- SeDelegateSessionUserImpersonatePrivilege

A conta não foi identificada nominalmente no relatório para preservar a privacidade. O SID foi usado localmente apenas para manter a consistência do pseudônimo.

### Interpretação

A concentração de 1.321 eventos em SYSTEM é compatível com o comportamento documentado do Windows: logons da conta Local System normalmente geram o evento 4672.

Os sete eventos da Conta-02 não devem ser tratados automaticamente como incidentes. O conjunto contém privilégios sensíveis, incluindo depuração de processos, backup/restauração, carregamento de drivers e representação de clientes. É necessário confirmar se a identidade é uma conta administrativa legítima e se os privilégios são esperados para essa conta.

A documentação Microsoft recomenda monitorar o evento 4672 quando a identidade não pertence às contas de serviço conhecidas nem a uma conta administrativa autorizada para receber os privilégios observados.

### Observação sobre a variação do total

A extração anterior apresentou 1.320 eventos SYSTEM e sete eventos para outra conta (total 1.327). A extração pseudonimizada posterior apresentou 1.321 e sete (total 1.328). Como cada comando utilizou uma janela móvel de sete dias em momentos diferentes, os resultados não são uma fotografia única; pode haver diferença por eventos novos, expiração de registros da janela ou diferenças de momento de coleta. Para análise estatística final, é necessário salvar uma única extração e calcular todos os totais sobre o mesmo conjunto.

### Próxima validação

Correlacionar o campo `SubjectLogonId` dos sete eventos 4672 da Conta-02 com o campo `TargetLogonId` dos eventos 4624 correspondentes. A correlação deve permitir identificar o tipo de logon, o processo, o pacote de autenticação e o contexto da sessão, sem expor o nome da conta no relatório.


### Detalhamento dos privilégios atribuídos à Conta-02

O conjunto informado para os sete eventos da Conta-02 foi:

| Privilégio | Descrição resumida |
|---|---|
| `SeSecurityPrivilege` | Gerenciar auditoria e log de segurança |
| `SeTakeOwnershipPrivilege` | Assumir propriedade de objetos |
| `SeLoadDriverPrivilege` | Carregar/descarregar drivers |
| `SeBackupPrivilege` | Executar operações de backup, com bypass de ACL para leitura |
| `SeRestorePrivilege` | Executar operações de restauração |
| `SeDebugPrivilege` | Depurar programas |
| `SeSystemEnvironmentPrivilege` | Modificar variáveis de ambiente do firmware |
| `SeImpersonatePrivilege` | Representar um cliente após autenticação |
| `SeDelegateSessionUserImpersonatePrivilege` | Representação de usuário em contexto de delegação de sessão |

O conjunto inclui direitos de alto impacto. Isso justifica validar a identidade e o contexto da sessão, mas não prova abuso: privilégios podem ser atribuídos a uma conta administrativa ou de serviço por configuração legítima.

**Ponto ainda não determinado:** a pseudonimização informa apenas que a Conta-02 não é o SID conhecido de SYSTEM; não informa se é conta local, domínio, serviço ou administrador autorizado. A próxima correlação com o 4624 deve esclarecer o tipo de logon e o contexto da sessão.


## 8. Correlação dos sete eventos 4672 com eventos 4624

Foi realizada correlação entre `SubjectLogonId` (4672) e `TargetLogonId` (4624), além da correspondência entre os SIDs da identidade, para os sete eventos da Conta-02.

**Resultado informado pelo responsável pelo laboratório:**

- 7 de 7 eventos 4672 da Conta-02 encontraram um evento 4624 correspondente.
- Os sete Logon IDs eram distintos, indicando sete sessões separadas.
- A conta foi classificada pelo script como conta local (domínio igual ao nome do computador).
- Todos os eventos correlacionados apresentaram Logon Type 2 (Interactive).
- O processo informado foi `C:\Windows\System32\svchost.exe`.
- O pacote de autenticação foi `Negotiate`.
- A origem foi classificada como `Localhost`.
- O SID da conta coincidiu nos eventos correlacionados.

Os horários observados foram 24/11/2026, 27/11/2026, 30/11/2026 e 01/12/2026. Os Logon IDs foram omitidos deste relatório para evitar exposição desnecessária de identificadores de sessão.

### Interpretação

A correspondência entre o SID e o Logon ID confirma que os sete eventos 4672 se referem a sete sessões locais interativas distintas da mesma identidade, e não a sete privilégios atribuídos a sessões SYSTEM.

O padrão é compatível com uma conta local que recebe privilégios especiais ao iniciar uma sessão interativa. Isso pode ser esperado para uma conta administrativa local, mas ainda não foi comprovado que a conta esteja autorizada a possuir esses privilégios.

O processo `svchost.exe` já havia sido associado no momento da análise ao serviço `UserManager`, com linha de comando `-k netsvcs -p -s UserManager` e assinatura Authenticode válida da Microsoft. Essa associação é um elemento de contexto, não prova isolada de legitimidade de todas as sessões.

### Avaliação atual

**Classificação:** atividade local com privilégios especiais — requer validação de autorização da conta.

Não há evidência suficiente para classificar como incidente. A prioridade passa a ser verificar se a conta é membro esperado do grupo local Administrators ou se os privilégios foram atribuídos por outra política autorizada.

### Próxima etapa

Verificar localmente, sem revelar o nome nem o SID da conta:
- se a identidade está cadastrada como usuário local;
- se a conta está habilitada;
- se pertence diretamente ao grupo local Administrators;
- se corresponde à conta atualmente utilizada pelo responsável pelo laboratório.

A membership direta é apenas parte da validação: privilégios também podem ser atribuídos por política local ou por grupos aninhados. Caso não seja membro direto do grupo Administrators, revisar a política de direitos de usuário antes de concluir que há privilégio indevido.


## 9. Validação da identidade associada aos sete eventos 4672

Foi realizada uma validação adicional, desta vez contando identidades únicas pelo SID e comparando o SID com a identidade atual do processo, os usuários locais e os membros diretos do grupo local Administradores.

**Resultado final informado pelo responsável pelo laboratório:**

| Campo | Resultado |
|---|---|
| Identidades distintas (excluindo SYSTEM) | 1 |
| Eventos 4672 associados à identidade | 7 |
| Conta local existente | Sim |
| Conta habilitada | Sim |
| É a identidade atual do usuário | Sim |
| Membro direto do grupo local Administradores | Sim |

A validação corrigiu a ambiguidade do agrupamento anterior, que havia exibido duas linhas com a mesma contagem. A nova consulta por SID único confirmou uma única identidade e sete eventos associados.

### Interpretação e conclusão

A identidade que recebeu os privilégios especiais é a própria conta local atualmente utilizada pelo responsável pelo laboratório, está habilitada e pertence diretamente ao grupo local Administradores.

Esse contexto explica de forma plausível a presença dos privilégios especiais nos sete eventos 4672. A atribuição é compatível com uma sessão interativa de uma conta administrativa local. Não foi observada, nessa validação, uma identidade desconhecida ou uma conta desabilitada recebendo esses privilégios.

**Classificação final deste conjunto de eventos:** comportamento administrativo esperado, com base nas evidências coletadas.

Esta conclusão é limitada aos sete eventos e à configuração consultada. Ela não comprova que toda a configuração de segurança do equipamento seja ideal ou que não existam outras ameaças. A autorização da conta deve ser considerada no contexto do uso pretendido do computador.

### Evidências e limitações

- O SID foi utilizado localmente para contar identidades distintas e comparar o usuário atual, sem ser publicado no relatório.
- O nome da conta e o SID não foram armazenados neste repositório.
- A associação direta ao grupo Administradores foi verificada; não foi feita avaliação completa de todas as políticas de direitos de usuário ou grupos aninhados.
- A checagem representa o estado atual do computador no momento em que o comando foi executado; não prova que a associação ao grupo era idêntica em todos os horários históricos dos eventos.


## 10. Análise dos sete eventos 4648 — credenciais explícitas

Foi realizada a extração dos sete eventos 4648 no período de sete dias, preservando pseudônimos apenas dentro daquela execução do script.

**Resultado informado pelo responsável pelo laboratório:**

| Campo | Resultado |
|---|---|
| Quantidade | 7 |
| Solicitante (Subject) | Conta-01 |
| Conta cujas credenciais foram usadas | Conta-02 |
| Solicitante e credencial | Identidades diferentes |
| Sessão do Subject correlacionada com 4624 | 7 de 7 |
| Tipo da sessão do Subject | 5 — Service |
| Processo | `C:\Windows\System32\svchost.exe` |
| PID | 2360 (decimal) |
| Destino | Localhost |
| Origem | Localhost |

Os pseudônimos desta tabela foram gerados em uma execução separada e não devem ser comparados diretamente com os pseudônimos Conta-01/Conta-02 utilizados em outras seções do relatório.

### Interpretação correta da correlação

O campo `SubjectLogonId` do evento 4648 foi comparado ao `TargetLogonId` de um evento 4624. Os sete eventos encontraram uma sessão correspondente do tipo 5 (Service), associada ao processo `svchost.exe` PID 2360.

Essa correspondência identifica a sessão de logon do **Subject** que iniciou a tentativa com credenciais explícitas. Ela não demonstra, por si só, que a conta indicada em **Account Whose Credentials Were Used** obteve uma nova sessão 4624 nem que a operação foi concluída com sucesso.

A documentação Microsoft define o evento 4648 como uma tentativa de logon por processo que especifica explicitamente as credenciais. Também afirma que o evento pode ocorrer rotineiramente durante a atividade normal do sistema operacional. O campo Subject representa a identidade que solicitou a operação; Account Whose Credentials Were Used representa a conta cujas credenciais foram fornecidas; e Target Server com valor `localhost` indica execução local.

### Contexto observado

A identificação anterior do PID 2360 associou o executável ao serviço `UserManager`, componente do Windows que fornece recursos de runtime para interação multiusuário. A linha de comando observada foi `svchost.exe -k netsvcs -p -s UserManager`, e o executável teve assinatura Authenticode válida da Microsoft.

O padrão — serviço do Windows, PID constante, origem e destino locais, sessão Subject do tipo serviço — é compatível com uma operação local de componente do sistema. Entretanto, a identidade de destino usada no 4648 ainda precisa ser validada para confirmar que é a conta esperada.

### Classificação preliminar

**Classificação:** evento 4648 recorrente associado ao serviço UserManager e ao uso local de credenciais explícitas; compatível com atividade de sistema, pendente de validação da conta de destino.

Não há evidência suficiente para classificar os sete eventos como abuso de credenciais. Também não se deve inferir que a conta de destino seja a mesma Conta-02 descrita na análise dos eventos 4672, pois os pseudônimos foram gerados separadamente e o resultado desta extração não foi comparado por SID.

### Próxima validação necessária

Verificar, sem exibir nomes ou SIDs, se a conta em `TargetUserName/TargetDomainName` do 4648:
- corresponde a um usuário local existente;
- é a identidade atual e/ou pertence ao grupo local Administradores;
- está habilitada;
- coincide com a conta que recebeu privilégios no conjunto de sete eventos 4672, mediante comparação local do SID/nome de conta.

A verificação deve ainda consultar a configuração do serviço `UserManager` (conta de inicialização/StartName) no momento atual. A consulta atual não prova retroativamente a configuração do serviço nas datas históricas dos eventos.


### Nota sobre a interpretação do evento 4648

A correlação de `SubjectLogonId` do 4648 com o `TargetLogonId` do 4624 identifica a sessão de quem **solicitou** o uso de credenciais explícitas. No resultado observado, essa sessão é do tipo 5 e pertence ao contexto do serviço/processo UserManager.

O campo `Account Whose Credentials Were Used` identifica uma segunda identidade: a conta cujas credenciais foram fornecidas. A presença de duas identidades diferentes é inerente ao cenário registrado pelo evento 4648 e não é, isoladamente, um sinal de comprometimento.

Os sete horários informados para 4648 coincidem com os horários dos sete eventos 4672 não-SYSTEM analisados anteriormente. Isso sugere uma possível relação entre a atividade do serviço UserManager e a criação das sessões interativas da conta local administrativa, mas a relação deve ser confirmada comparando localmente a conta-alvo do 4648 com o SID da conta que recebeu o 4672.

A documentação Microsoft observa expressamente que o 4648 também é gerado rotineiramente durante a atividade normal do sistema operacional. Seu uso em conjunto com conta-alvo, destino, processo, horário e demais eventos é necessário para classificar a atividade.


## 11. Validação final dos eventos 4648 — identidade-alvo confirmada

Foi executada a comparação local do SID da conta indicada em `TargetUserName/TargetDomainName` nos eventos 4648 com o SID da conta observada nos sete eventos 4672, além da validação da conta local e da configuração do serviço UserManager.

**Resultado informado pelo responsável pelo laboratório:**

| Verificação | Resultado |
|---|---|
| Eventos 4648 analisados | 7 |
| Identidade solicitante (Subject) | SYSTEM |
| Conta cujas credenciais foram usadas (Target) | Uma conta local |
| Conta-alvo igual à conta associada aos sete eventos 4672 | Sim |
| Conta-alvo habilitada | Sim |
| Conta-alvo é a identidade atual | Sim |
| Conta-alvo é membro direto de Administradores | Sim |
| Serviço UserManager | Running |
| UserManager executado como | SYSTEM |

O pseudônimo da conta-alvo não foi armazenado, e nenhum SID ou nome real de usuário foi publicado.

### Linha de interpretação consolidada

Os sete eventos 4648 foram registrados no mesmo contexto temporal dos sete logons interativos 4624 e dos sete eventos 4672 não-SYSTEM analisados anteriormente. A comparação local confirmou que a conta cujas credenciais foram fornecidas no 4648 é a mesma conta local administrativa que recebeu os privilégios especiais no 4672.

O Subject dos eventos 4648 é SYSTEM, e sua sessão foi correlacionada pelo `SubjectLogonId` a uma sessão 4624 de tipo 5, associada ao processo `svchost.exe` PID 2360. Esse PID foi identificado via `tasklist /svc` como o serviço UserManager. A configuração consultada mostrou o serviço em execução e iniciado como SYSTEM.

A Microsoft descreve o evento 4648 como uma tentativa de logon com credenciais explicitamente especificadas e observa que ele também ocorre periodicamente durante a atividade normal do sistema operacional. A Microsoft descreve UserManager como o serviço que fornece componentes de runtime necessários à interação multiusuário. Esses dados sustentam a hipótese de uma operação local de sistema durante a atividade de logon do usuário, mas a documentação consultada não estabelece que toda ocorrência com essa combinação de campos seja necessariamente esperada.

### Conclusão do caso observado

**Classificação final:** atividade provavelmente legítima do Windows, associada ao serviço UserManager e às sessões locais da conta administrativa atualmente utilizada. Não há evidência suficiente nos sete eventos analisados para classificar a atividade como abuso de credenciais ou incidente.

A conclusão é restrita à sequência de eventos examinada e ao estado atual das configurações consultadas. Não representa uma certificação de segurança do computador, não exclui outras ameaças e não substitui uma análise completa do host.

### Observação de segurança sobre a conta

A conta local está habilitada e pertence diretamente ao grupo Administradores. Isso ajuda a explicar os privilégios registrados, mas não significa que seja ideal utilizar uma conta administrativa para todas as tarefas cotidianas. A Microsoft recomenda limitar a quantidade de contas no grupo Administradores. A decisão de manter uma conta administrativa deve considerar o uso do computador e a necessidade operacional; não foram feitas alterações na configuração.

### Referências adicionais

- [Microsoft Learn — Event 4648: A logon was attempted using explicit credentials](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648)
- [Microsoft Learn — User Manager service](https://learn.microsoft.com/windows/iot/iot-enterprise/optimize/services)
- [Microsoft Learn — Local accounts](https://learn.microsoft.com/en-us/windows/security/identity-protection/access-control/local-accounts)
