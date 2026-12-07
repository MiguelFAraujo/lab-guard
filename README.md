# Lab Guard — Mapa de Alterações (90 Dias), Snapshots SHA-256 & Rollback

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Retention](https://img.shields.io/badge/retention-90%20days-green)
![Security](https://img.shields.io/badge/integrity-SHA--256%20%2B%20Token-orange)

Camada de governança e segurança do **IDT-Lab** que garante snapshot prévio, mapa auditável, publicação no **Mural** (`/mnt/storage/lab/office/wall.md` / `:8288/mural`) e **rollback em 1 clique ou comando** para toda alteração de sistema, configuração ou código, com retenção garantida de **90 dias (3 meses)**.

## Fluxo

```bash
# 1. Antes de alterar qualquer arquivo/serviço:
lab-guard capture --title "Ajuste X" --paths /caminho/arquivo --risk low

# 2. Após validar a alteração:
lab-guard seal --id CHG-... --summary "Alteração validada com testes"

# 3. Se precisar reverter em até 90 dias:
lab-guard rollback --id CHG-... --reason "motivo"
```

## Testes

```bash
python3 -m unittest discover -s tests -v
```
