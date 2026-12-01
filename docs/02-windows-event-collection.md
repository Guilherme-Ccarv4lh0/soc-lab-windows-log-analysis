# 02 — Coleta de eventos do Windows

## Eventos estudados

| Event ID | Significado | Campos úteis para investigação |
|---|---|---|
| 4624 | Logon bem-sucedido | TargetUserName, LogonType, IpAddress e WorkstationName quando disponíveis |
| 4625 | Falha de logon | TargetUserName, LogonType, Status, SubStatus, IpAddress e WorkstationName quando disponíveis |
| 4740 | Conta bloqueada | Account Name e Caller Computer Name |

**Atenção:** o evento 4740 informa o nome do computador chamador em `Caller Computer Name`. Esse campo não é um endereço IP. Já os campos de endereço IP e estação de trabalho dos eventos 4624/4625 podem não ser preenchidos em todos os contextos de autenticação.

## Ambiente recomendado

- Uma VM Windows sob seu controle.
- Uma conta local de laboratório, sem credenciais reais.
- Política de auditoria habilitada conforme o objetivo do teste.
- Snapshot da VM antes de alterar configurações.

Não faça mudanças em estações de clientes ou ambientes de produção para este exercício.

## Consulta com PowerShell

Exemplo para consultar os eventos 4624, 4625 e 4740 das últimas 24 horas no log Security:

```powershell
$startTime = (Get-Date).AddHours(-24)

Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    Id        = 4624, 4625, 4740
    StartTime = $startTime
} | Select-Object TimeCreated, Id, MachineName, ProviderName, Message
```

A leitura do log Security requer permissões apropriadas. A propriedade Message é renderizada localmente e pode conter dados sensíveis; não publique resultados reais sem sanitização.

## Roteiro de validação

1. Registre versão/edição do Windows e hostname da VM.
2. Registre a política de auditoria habilitada.
3. Gere uma autenticação de teste autorizada.
4. Localize o evento no Event Viewer em Windows Logs > Security.
5. Compare os campos observados com a documentação oficial.
6. Para o 4740, registre o Caller Computer Name como nome de computador, sem convertê-lo em IP.
7. Salve apenas evidências sanitizadas no repositório.

## Referências

- [Event 4624 — Microsoft Learn](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)
- [Event 4625 — Microsoft Learn](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [Event 4740 — Microsoft Learn](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)
- [Advanced Audit Policy — Microsoft Learn](https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
