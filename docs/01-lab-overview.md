# 01 — Visão geral do laboratório

## Cenário

O laboratório representa uma estação Windows fictícia chamada `WS-ACCT-01`, um controlador de domínio fictício `DC-LAB-01` e contas de demonstração. Os registros em `data/` são sintéticos e não foram extraídos de uma rede real.

O exercício simula uma fila de alertas de autenticação que um analista SOC precisa triar.

## Objetivos de aprendizagem

- Compreender eventos de autenticação do Windows.
- Correlacionar falhas, sucessos e bloqueios de conta.
- Separar comportamento anômalo de explicações legítimas.
- Produzir consultas reutilizáveis e documentar decisões de triagem.

## Perguntas da investigação

1. Há concentração de falhas por conta, host ou origem?
2. As falhas são seguidas por um logon bem-sucedido?
3. A origem é esperada para aquele usuário e ativo?
4. Existe evento de bloqueio correlacionável?
5. Há explicações alternativas, como senha desatualizada em serviço ou tarefa agendada?

## Limites

- O CSV é um esquema normalizado para estudo, não uma cópia de eventos XML brutos.
- Endereços e nomes são fictícios ou reservados para documentação.
- Limiares de detecção são didáticos e precisam de calibração antes de uso real.
- Um alerta é uma hipótese, não uma conclusão automática.
- O evento 4740 fornece o nome do computador chamador, não um endereço IP.

## Critério de conclusão

O laboratório será concluído quando a coleta local for validada, os dados sintéticos forem analisados, as consultas forem testadas em um ambiente compatível e um relatório de investigação for preenchido com evidências e limitações.
