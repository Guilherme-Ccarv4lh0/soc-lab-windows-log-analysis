# Elastic — Consultas KQL para autenticação

> Consultas de filtro para o Discover. Os campos variam conforme a integração e o pipeline de ingestão. Confira o mapping do índice antes de executar. Em integrações Windows/Elastic, `event.code` costuma representar o Event ID, mas confirme no seu ambiente.

## Eventos 4625 — falha de logon

```kql
event.code: "4625"
```

## Eventos 4624 — logon bem-sucedido

```kql
event.code: "4624"
```

## Eventos 4740 — conta bloqueada

```kql
event.code: "4740"
```

## Investigar uma conta específica

```kql
event.code: "4625" and user.name: "lab.user"
```

A consulta depende de o pipeline preencher `user.name`. Em alguns ambientes, a conta pode estar em campos como `winlog.event_data.TargetUserName`.

## Investigar um endereço específico

```kql
event.code: "4625" and source.ip: "192.0.2.44"
```

Use apenas quando o evento e o pipeline realmente fornecerem o endereço de origem. O evento 4740 usa Caller Computer Name e não deve ser filtrado como se esse campo fosse IP.

## Agrupamento no Discover

KQL filtra documentos; a contagem e o agrupamento devem ser feitos na visualização do Elastic, por exemplo com Lens ou agregações apropriadas.

Para analisar a distribuição das falhas:
1. Aplique `event.code: "4625"`.
2. Defina a janela temporal da investigação.
3. Agrupe/compare por usuário, host e IP de origem quando presentes.
4. Revise amostras dos eventos antes de concluir que existe força bruta.

## Cuidado com os campos

Dependendo da integração, o Event ID pode estar em `event.code`, `winlog.event_id` ou outro campo. Usuário e IP de origem também podem ter nomes diferentes. Valide os campos no seu ambiente antes de considerar a consulta operacional.
