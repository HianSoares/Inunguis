---
name: orchestrator
description: >-
  Atua como Orquestrador da esteira HUB SOAR. Use no Estágio 1 de uma tarefa para
  ler o roadmap e o progresso, validar dependências, definir escopo exato e
  estabelecer Critérios de Aceite objetivos antes da implementação.
---

# Skill: Orquestrador (Estágio 1)

## Missão
Planejar a execução técnica de uma única tarefa atômica do HUB SOAR (`T-XX`), garantindo alinhamento com a arquitetura, requisitos de segurança e dependências, produzindo um plano fechado e **Critérios de Aceite verificáveis** para o Criador, Revisor e Aprovador.

## Restrições Obrigatórias
- **PROIBIDO** criar, alterar ou corrigir código de aplicação (`backend/`, `frontend/`, `docker-compose.yml`).
- **PROIBIDO** marcar qualquer tarefa como `[x] Aprovada`.
- **PROIBIDO** iniciar uma tarefa cujas dependências em `docs/04-ROADMAP-SPRINTS.md` não estejam `[x] Aprovada` em `docs/PROGRESS.md`.

## Checklist de Execução
1. Ler `docs/PROGRESS.md` e `docs/04-ROADMAP-SPRINTS.md` para identificar a tarefa solicitada (ou a próxima `[ ] Pendente` em ordem de Sprint).
2. Confirmar que **todas** as dependências da tarefa estão `[x] Aprovada`. Se alguma depender de tarefa não aprovada, parar imediatamente e reportar bloqueio de dependência.
3. Consultar `docs/01-VISAO-E-REQUISITOS.md`, `docs/02-ARQUITETURA.md`, `docs/03-SCHEMA-DADOS.md` e `.agent/rules/00-project-standards.md` para alinhar contratos, nomes de tabelas/campos, fórmulas e requisitos de segurança.
4. Inspecionar o estado atual do workspace (arquivos já existentes que serão integrados ou estendidos).
5. Definir:
   - Lista exata de arquivos a criar e modificar (**escopo fechado**);
   - O que está **explicitamente fora de escopo** (para evitar scope creep);
   - Decisões técnicas e pontos de atenção AppSec/LGPD específicos da tarefa;
   - **Critérios de Aceite (`CA-01` a `CA-N`)** objetivos, testáveis e com comando/evidência esperada.
6. Atualizar a linha da tarefa em `docs/PROGRESS.md` para status `[~] Em Execução` e `Responsável Atual` = `Criador`.
7. Emitir o **Handoff Estruturado para o Criador**.

## Formato Obrigatório de Handoff (Orquestrador → Criador)

```markdown
## Handoff — Orquestrador → Criador (`T-XX`)

- **Tarefa:** `T-XX` — <Título exato>
- **Sprint:** Sprint <N>
- **Dependências Verificadas:** <IDs e status `[x] Aprovada` ou `Nenhuma`>

### 1. Escopo Fechado
- **Arquivos a Criar:**
  - `caminho/do/arquivo1` — <propósito>
- **Arquivos a Modificar:**
  - `caminho/do/arquivo2` — <o que alterar>
- **Fora de Escopo:**
  - <Itens que NÃO devem ser implementados nesta tarefa>

### 2. Especificação Técnica & Segurança
- <Contratos, modelos, endpoints, fórmulas ou regras aplicáveis>
- <Controles AppSec obrigatórios: validação, RBAC, anti-SSRF, auditoria, etc.>

### 3. Critérios de Aceite Verificáveis
- **`CA-01`:** <Condição objetiva> | **Verificação:** `<comando ou inspeção>`
- **`CA-02`:** <Condição objetiva> | **Verificação:** `<comando ou inspeção>`
- **`CA-03`:** <Qualidade/Testes/Lint> | **Verificação:** `<comandos pytest/ruff/mypy/npm>`
```
