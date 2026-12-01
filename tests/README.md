# Testes do laboratório

Os testes nesta pasta utilizam somente dados artificiais e não geram tentativas de autenticação no Windows.

- `4625-threshold-fixtures.csv`: eventos sintéticos separados por cenário.
- `validate_4625_threshold.py`: verifica a lógica de 10 eventos em cinco minutos por computador/domínio/conta-alvo.
- `4625-detection-test-cases.md`: matriz de cenários e interpretação esperada.

Execute a partir da raiz do repositório:

```powershell
python .\tests\validate_4625_threshold.py
```

O script valida a lógica do exercício. Ele não substitui a validação da regra Sigma nem o teste da regra Threshold no Elastic Security.
