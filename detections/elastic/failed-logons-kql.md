# Elastic — Consultas KQL para autenticação

> Consultas de referência. O nome dos campos depende do pipeline de ingestão e do mapeamento ECS adotado. Confira o mapping do seu índice antes de executar.

## Falhas de logon (evento 4625)

```kql
event.code: "4625"
```

## Sucesso de logon (evento 4624)

```kql
event.code: "4624"
```

## Falhas por conta em janela temporal

Exemplo de filtros no Discover:
- `event.code: "4625"`
- Agrupe por `user.name`, `host.name` e `source.ip`.
- Ajuste o período e avalie a concentração de ocorrências.

## Cuidado com os campos

Em diferentes integrações, o Event ID pode estar em `event.code`, `winlog.event_id` ou outro campo. Usuário e IP de origem também podem ter nomes diferentes. Valide os campos no seu ambiente antes de considerar a consulta operacional.
