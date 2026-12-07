# SPEC — Lab Guard (Mapa, Rastreio 90 Dias & Rollback)

- **Status:** `APPROVED`
- **Tipo:** `service`
- **Repositório Local:** `/home/miguel/services/lab-guard`

## 1. Problema & Objetivo
Garantir rastreabilidade total, segurança de dados e reversibilidade (rollback em 1 clique/comando) para todas as alterações de código, configuração e serviços no IDT-Lab com retenção obrigatória de 90 dias (3 meses).

## 2. Público & Onde Roda
Operador único (`Miguel`, `TELEGRAM_CHAT_ID: 1008088231`) no IDT-Lab (`100.104.13.42`), via CLI (`lab-guard`), Mural Web (`:8288/mural`) e Telegram.

## 3. Escopo MVP
- Ledger SQLite (`/mnt/storage/lab/change-guard/ledger.db`) com retenção mínima de 90 dias.
- Snapshots pré-alteração (`cp -a` + manifest SHA-256) e geração automática de `rollback.sh`.
- Registro automático no Mural (`/mnt/storage/lab/office/wall.md`), mapa JSON (`change-map.json`) e notificação Telegram.
- Execução segura de rollback com verificação SHA-256 e proteção por token (`0600`).

## 4. Stack & Infraestrutura
Python 3 stdlib only, SQLite WAL, `systemd --user` timer semanal `lab-guard-prune.timer`, integrado ao `office-wall.service` (`:8288`).

## 5. Segurança & Dados
- Diretório `/mnt/storage/lab/change-guard` com `chmod 700` e `.rollback_token` com `chmod 600`.
- Nenhum segredo ou snapshot vai para Git; `.gitignore` protege `.env`, `*.db`, chaves e snapshots.

## 6. Critérios de Aceite
- `python3 -m unittest discover -s tests -v` 100% verde (captura, seal, verificação SHA-256, mural prepend, rollback real restaurando conteúdo original, retenção 90d).

## 7. Arquitetura Always-On (5 Blocos)
Event Inbox (ledger imutável de mudanças), Timers (`lab-guard-prune.timer` semanal só para >90d), Memory (`ledger.db` + `change-map.json`), Permissions (token obrigatório para rollback via API/UI), Outbox (Mural + Telegram).
