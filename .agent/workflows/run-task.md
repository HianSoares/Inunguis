---
description: Executa uma tarefa completa do roadmap HUB SOAR passando pelos 4 estágios obrigatórios (Orquestrador, Criador, Revisor e Aprovador).
---

# Workflow: `/run-task <T-XX>`

Use este workflow para executar ponta a ponta uma tarefa do roadmap (ex.: `/run-task T-01`). Se `<T-XX>` não for informado, selecionar a primeira tarefa `[ ] Pendente` em `docs/PROGRESS.md` cujas dependências estejam satisfeitas.

## Pré-checagem
1. Ler `.agent/rules/01-pipeline-protocol.md` e `.agent/rules/00-project-standards.md`.
2. Ler `docs/PROGRESS.md` e `docs/04-ROADMAP-SPRINTS.md` para localizar `T-XX` e verificar suas dependências.
3. Se houver dependência não `[x] Aprovada`, interromper e informar o usuário qual tarefa deve ser executada primeiro.

## Estágio 1 — Orquestrador
1. Ler e seguir integralmente `.agent/skills/orchestrator/SKILL.md`.
2. Produzir o **Handoff — Orquestrador → Criador (`T-XX`)** com Escopo Fechado e `CA-01..CA-N`.
3. Atualizar `docs/PROGRESS.md`: `Status` = `[~] Em Execução`, `Responsável Atual` = `Criador`.

## Estágio 2 — Criador
1. Ler e seguir integralmente `.agent/skills/builder/SKILL.md`.
2. Implementar código e testes estritamente dentro do Escopo Fechado.
3. Rodar todos os testes e linters aplicáveis e corrigir eventuais falhas antes de entregar.
4. Atualizar `docs/PROGRESS.md`: `Status` = `[?] Em Revisão`, `Responsável Atual` = `Revisor`.
5. Produzir o **Handoff — Criador → Revisor (`T-XX`)**.

## Estágio 3 — Revisor (Loop de Correção até 3 Ciclos)
1. Ler e seguir integralmente `.agent/skills/reviewer/SKILL.md`.
2. Auditar todo o código criado/alterado contra arquitetura, testes e checklist AppSec/LGPD.
3. Emitir o **Relatório de Auditoria — Revisor (`T-XX`)**:
   - Se **`REPROVADO`**:
     - Se contagem de reprovações `< 3`: atualizar `docs/PROGRESS.md` para `[~] Em Execução` (`Criador`), retornar ao **Estágio 2** corrigindo todos os itens numerados e reexecutar o **Estágio 3**.
     - Se contagem de reprovações `== 3`: pausar a esteira e escalar o bloqueio ao usuário.
   - Se **`APROVADO PARA GATE`**: avançar para o **Estágio 4**.

## Estágio 4 — Aprovador (Release Gate)
1. Ler e seguir integralmente `.agent/skills/approver/SKILL.md`.
2. Validar individualmente todos os `CA-01..CA-N`, executar suíte de testes/lint/build e checar saúde do ambiente.
3. Emitir o **Release Gate — Aprovador (`T-XX`)**:
   - Se **`BLOQUEADA`**: atualizar `docs/PROGRESS.md` para `[~] Em Execução` (`Criador`) e retornar ao **Estágio 2** (respeitando o limite total de 3 ciclos).
   - Se **`APROVADA`**:
     1. Atualizar `docs/PROGRESS.md` marcando `T-XX` como `[x] Aprovada`, atualizar o resumo da sprint e registrar data/notas.
     2. Apresentar ao usuário o resumo consolidado da entrega e a mensagem sugerida de commit semântico.
