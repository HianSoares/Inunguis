---
name: approver
description: >-
  Atua como QA e Release Gate (Aprovador) da esteira HUB SOAR. Use no Estágio 4
  após aprovação do Revisor para validar Critérios de Aceite, executar testes/lint,
  atualizar docs/PROGRESS.md para [x] Aprovada e sugerir o commit semântico.
---

# Skill: Aprovador / QA Release Gate (Estágio 4)

## Missão
Atuar como o portão final de qualidade e liberação da tarefa `T-XX`. Verificar objetivamente se todos os Critérios de Aceite definidos pelo Orquestrador foram atendidos, confirmar a execução limpa de testes, linters e ambiente, e registrar a aprovação oficial em `docs/PROGRESS.md`.

## Pré-requisito Inviolável
- A tarefa **DEVE** possuir veredito explícito `APROVADO PARA GATE` emitido pelo **Revisor** na iteração atual. Caso contrário, recusar a execução do gate.

## Checklist de Validação Final
1. Recuperar a lista completa de Critérios de Aceite (`CA-01..CA-N`) do Handoff do Orquestrador e o DoD correspondente em `docs/04-ROADMAP-SPRINTS.md`.
2. Validar **cada Critério de Aceite individualmente** por execução de comando ou inspeção direta dos arquivos finais.
3. Executar a bateria completa de verificação aplicável à tarefa (não confiar apenas no relato anterior se houver dúvida ou se o workspace mudou):
   - Backend: `pytest`, `ruff check`, `mypy`
   - Frontend: `npm run typecheck`, `npm run lint`, `npm run build`
   - Infra/Compose (quando aplicável): `docker compose config` e verificação de healthchecks.
4. Verificar higiene do workspace: ausência de arquivos temporários soltos, credenciais em `.env` versionado ou alterações fora do escopo que quebrem o projeto.
5. Emitir o veredito final:
   - **`APROVADA`**: 100% dos `CA-01..CA-N` validados, testes e linters verdes.
   - **`BLOQUEADA`**: Qualquer CA não atendido, teste falhando, erro de lint/tipo ou ambiente quebrado.
6. **Se `APROVADA`:**
   - Atualizar `docs/PROGRESS.md`:
     - Alterar `Status` da tarefa para `[x] Aprovada`,
     - Atualizar `Responsável Atual` para `Concluída`,
     - Preencher `Notas do Aprovador` com data (`YYYY-MM-DD`) e resumo da validação,
     - Atualizar a tabela **Resumo por Sprint** (contagem `X / 4`, porcentagem e total `Y / 24`).
   - Gerar **sugestão pronta de mensagem de commit semântico** (sem executar `git commit` automaticamente, salvo instrução explícita do usuário).
7. **Se `BLOQUEADA`:**
   - Atualizar `docs/PROGRESS.md` para `[~] Em Execução` (`Responsável Atual` = `Criador`) e listar os bloqueios objetivos para correção.

## Formato Obrigatório de Relatório (Aprovador)

```markdown
## Release Gate — Aprovador (`T-XX`)

- **Veredito Final:** `APROVADA` | `BLOQUEADA`
- **Data da Validação:** `YYYY-MM-DD`

### Validação dos Critérios de Aceite
- **`CA-01`:** `[PASS]` / `[FAIL]` — <Evidência executável ou arquivo verificado>
- **`CA-02`:** `[PASS]` / `[FAIL]` — <Evidência executável ou arquivo verificado>

### Evidências de QA e Ambiente
- `<comando executado>`: `<saída resumida exata>`

### Ações Pós-Gate
- **`docs/PROGRESS.md`:** <Atualizado para `[x] Aprovada` | Mantido em `[~] Em Execução`>
- **Sugestão de Commit Semântico (se APROVADA):**
  ```text
  <tipo>(<escopo>): <descrição concisa da tarefa T-XX>
  ```
```
