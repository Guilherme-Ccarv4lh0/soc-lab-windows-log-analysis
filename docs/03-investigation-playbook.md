# 03 — Playbook: falhas de autenticação

## Objetivo

Orientar a triagem de uma sequência incomum de falhas 4625, considerando possíveis eventos 4624 e 4740 relacionados.

## 1. Validar o alerta

- Confirme janela de tempo, host e origem.
- Verifique se as ocorrências pertencem à mesma conta ou a contas diferentes.
- Remova duplicidades de coleta quando possível.
- Avalie se os campos necessários estão disponíveis.

## 2. Enriquecer o contexto

- A conta é humana, administrativa, de serviço ou compartilhada?
- O ativo é estação, servidor ou controlador de domínio?
- A origem pertence a VPN, proxy, NAT ou equipamento conhecido?
- Houve mudança recente de senha, atualização, tarefa agendada ou serviço?
- O usuário reconhece a atividade?

## 3. Correlacionar

Procure falhas próximas no tempo, logons bem-sucedidos posteriores, bloqueio da conta, atividade no mesmo ativo e outras evidências independentes.

## 4. Considerar hipóteses alternativas

- Senha digitada incorretamente.
- Serviço ou tarefa com credencial antiga.
- Aplicativo que utiliza credencial armazenada.
- Erro operacional ou integração desconfigurada.
- Tentativa automatizada ou direcionada de acesso.

Não classifique como força bruta apenas por haver várias falhas. Avalie frequência, distribuição entre contas, origem, contexto do ativo e evidências adicionais.

## 5. Decidir e registrar

Registre evidências, hipótese principal, alternativas, confiança, lacunas, ações recomendadas e necessidade de escalonamento.

Não bloqueie contas, isole ativos ou altere controles em ambiente real sem autorização e procedimento aprovado.

## MITRE ATT&CK

A técnica [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) pode ser relevante quando o conjunto de evidências sustenta essa hipótese. A existência de falhas de logon, isoladamente, não confirma a técnica.
