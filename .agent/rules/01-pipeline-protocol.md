---
trigger: always_on
---

# HUB SOAR — Protocolo da Esteira de Execução (4 Estágios)

Toda tarefa do roadmap (`T-01` a `T-24` em `docs/04-ROADMAP-SPRINTS.md`) **DEVE** percorrer sequencialmente os **4 estágios obrigatórios** abaixo.

```text
[1. Orquestrador] --> [2. Criador] --> [3. Revisor] --(REPROVADO)--> [2. Criador]
                                             |
                                    (APROVADO PARA GATE)
                                             v
                                      [4. Aprovador] --(BLOQUEADA)--> [2. Criador]
                                             |
                                         (APROVADA)
                                             v
                            [Atualiza docs/PROGRESS.md -> [x] Aprovada]
```

---

## 1. Papéis e Restrições Estritas

| Estágio | Skill Oficial | Responsabilidade Principal | Proibição Absoluta |
| :--- | :--- | :--- | :--- |
| **1. Orquestrador** | `.agent/skills/orchestrator/SKILL.md` | Ler roadmap/progresso, checar dependências, fechar escopo e definir **Critérios de Aceite (`CA-01..CA-N`)**. | **Proibido** escrever ou editar código de produção. |
| **2. Criador** | `.agent/skills/builder/SKILL.md` | Implementar estritamente o plano do Orquestrador seguindo `00-project-standards.md`, escrever testes e rodar QA local. | **Proibido** auto-aprovar ou marcar `[x] Aprovada` em `docs/PROGRESS.md`. |
| **3. Revisor** | `.agent/skills/reviewer/SKILL.md` | Auditar diff como Tech Lead + AppSec Reviewer. Emitir `APROVADO PARA GATE` ou `REPROVADO` com correções numeradas. | **Proibido** editar código de produção diretamente ou avançar sem correção de achados críticos/altos. |
| **4. Aprovador** | `.agent/skills/approver/SKILL.md` | Executar QA/Release Gate: validar todos os `CA-01..CA-N`, testes, linters e saúde do ambiente. Emitir `APROVADA` ou `BLOQUEADA`. | **Proibido** aprovar com testes falhando, critérios parciais ou ambiente quebrado. |

---

## 2. Regras de Ouro Invioláveis

1. **Nenhuma Etapa Pode Ser Pulada:** Mesmo tarefas simples de infraestrutura devem passar por Orquestrador → Criador → Revisor → Aprovador.
2. **Autoridade Exclusiva sobre `docs/PROGRESS.md`:**
   - Orquestrador marca `[~] Em Execução` ao iniciar a tarefa.
   - Criador marca `[?] Em Revisão` ao entregar o handoff completo.
   - **Somente o Aprovador** tem autoridade para marcar uma tarefa como `[x] Aprovada` e atualizar a contagem da sprint em `docs/PROGRESS.md`.
3. **Loop de Correção Limitado:**
   - Se o Revisor emitir `REPROVADO` (ou o Aprovador emitir `BLOQUEADA`), a tarefa retorna para `[~] Em Execução` com o Criador aplicando todas as correções obrigatórias.
   - Limite máximo de **3 ciclos de reprovação** na mesma tarefa; na 3ª reprovação consecutiva, pausar e escalar ao usuário com diagnóstico objetivo.
4. **Handoff Estruturado Obrigatório:** Cada transição de estágio exige o preenchimento completo do template de relatório definido na respectiva `SKILL.md`, garantindo rastreabilidade e evitando contexto implícito.
5. **Evidência Real Obrigatória:** Nenhum agente pode declarar "testes passaram" sem ter executado o comando após a última edição e observado o resultado real.
