---
description: Executa apenas os estágios de Revisor (AppSec + Tech Lead) e Aprovador (QA/Release Gate) sobre alterações já existentes no workspace.
---

# Workflow: `/review-gate [T-XX]`

Use este workflow quando código já tiver sido implementado ou alterado manualmente no workspace e precisar passar pela auditoria formal (**Revisor → Aprovador**) antes do commit.

## Passo 1 — Identificação do Escopo e Critérios
1. Ler `.agent/rules/00-project-standards.md` e `.agent/rules/01-pipeline-protocol.md`.
2. Identificar as alterações no workspace (via `git status` e `git diff`, se Git estiver inicializado, ou inspecionando os arquivos da tarefa `[T-XX]`).
3. Recuperar a definição da tarefa e DoD em `docs/04-ROADMAP-SPRINTS.md` (e o plano/CAs do Orquestrador na conversa, se houver; caso contrário, derivar os CAs objetivos a partir do DoD oficial da tarefa antes de auditar).

## Passo 2 — Estágio 3: Revisor (Tech Lead + AppSec)
1. Ler e seguir integralmente `.agent/skills/reviewer/SKILL.md`.
2. Auditar cada arquivo alterado aplicando o checklist completo de Arquitetura, Qualidade/Testes e AppSec/LGPD.
3. Emitir o **Relatório de Auditoria — Revisor**:
   - Se **`REPROVADO`**: atualizar `docs/PROGRESS.md` (se aplicável a `T-XX`) para `[~] Em Execução` (`Criador`), exibir a lista numerada de correções obrigatórias e **encerrar sem avançar ao Aprovador**.
   - Se **`APROVADO PARA GATE`**: prosseguir ao Passo 3.

## Passo 3 — Estágio 4: Aprovador (Release Gate)
1. Ler e seguir integralmente `.agent/skills/approver/SKILL.md`.
2. Validar cada Critério de Aceite, rodar `pytest`/`ruff`/`mypy` (e `npm run typecheck`/`lint`/`build` se houver alterações em `frontend/`) e confirmar ambiente íntegro.
3. Emitir o **Release Gate — Aprovador**:
   - Se **`BLOQUEADA`**: reportar exatamente o que falhou e manter a tarefa pendente de correção.
   - Se **`APROVADA`**: atualizar `docs/PROGRESS.md` para `[x] Aprovada` (se vinculado a uma tarefa `T-XX`), atualizar contadores da Sprint e sugerir a mensagem de commit semântico.
