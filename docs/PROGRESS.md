# HUB SOAR — Quadro de Progresso das Tarefas

> **Regra de Governança:** Nenhuma tarefa pode pular estágios da esteira (**Orquestrador → Criador → Revisor → Aprovador**). **Apenas o agente Aprovador** pode alterar o status de uma tarefa para `[x] Aprovada` após validar Critérios de Aceite, testes, linters e ambiente.

## Legenda de Status

- `[ ] Pendente` — Tarefa aguardando início pelo Orquestrador.
- `[~] Em Execução` — Tarefa planejada pelo Orquestrador e em implementação pelo Criador (ou em ciclo de correção).
- `[?] Em Revisão` — Implementação concluída pelo Criador; aguardando auditoria do Revisor ou Gate do Aprovador.
- `[x] Aprovada` — Validada pelo Aprovador com todos os Critérios de Aceite comprovados.

---

## Resumo por Sprint

| Sprint | Tema | Concluídas | Progresso |
| :--- | :--- | :---: | :---: |
| Sprint 1 | Fundação & Infraestrutura | `4 / 4` | `100%` |
| Sprint 2 | Ingestão & Normalização Multi-Ferramenta | `4 / 4` | `100%` |
| Sprint 3 | Triagem, Risk Score Dinâmico & Auditoria | `4 / 4` | `100%` |
| Sprint 4 | Aprendizado Camada 1, Fila Esperados & Spike Detection | `4 / 4` | `100%` |
| Sprint 5 | Correlação Cross-Tool & Camada 2 Vetorial | `4 / 4` | `100%` |
| Sprint 6 | Governança, Tuning na Origem, Auth/RBAC & Hardening | `4 / 4` | `100%` |
| **Total** | **HUB SOAR MVP Completo** | **`24 / 24`** | **`100%`** |

---

## Quadro Vivo de Tarefas

| ID | Tarefa | Sprint | Status | Responsável Atual | Notas do Aprovador |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `T-01` | Docker Compose, Banco com `pgvector`, Redis e `.env.example` | Sprint 1 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (Compose OK, Postgres+pgvector e Redis healthy). |
| `T-02` | Skeleton FastAPI, Configuração Tipada, Logging JSON e Toolchain QA | Sprint 1 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (8/8 pytest, ruff, mypy strict, Docker non-root HTTP 200). |
| `T-03` | SQLAlchemy Async, Alembic e Healthcheck de Dependências (`/health/ready`) | Sprint 1 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (Alembic upgrade/downgrade/upgrade PG16+pgvector, /health/ready 200/503 real, 14/14 pytest, ruff, mypy strict e Docker build OK). |
| `T-04` | Skeleton Next.js (App Router, TypeScript Strict, Tailwind CSS) | Sprint 1 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (typecheck, lint, build Next.js standalone e Docker non-root HTTP 200 OK). |
| `T-05` | Models SQLAlchemy e Migração Alembic das Tabelas Core | Sprint 2 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (10 tabelas + HNSW pgvector + trigger append-only em audit_logs, Alembic up/down/up, 21/21 pytest unit+integration, ruff, mypy strict e Docker build OK). |
| `T-06` | Schema Normalizado OCSF-Lite, Extrator de Entidades e Ingestão Idempotente | Sprint 2 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (OCSF-lite, normalizador QRadar/Trend/Wazuh, allowlist is_correlatable, ingestão idempotente PG16, 29/29 pytest, ruff, mypy strict e Docker build OK). |
| `T-07` | Conectores QRadar, Trend Vision One e Wazuh (Com Modo Mock Offline) | Sprint 2 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (anti-SSRF, retry tenacity, circuit breaker, Modo Mock 3 fontes, 39/39 unitários OK, ruff, mypy strict e Docker wheel MOCK_COUNTS=2,2,2). |
| `T-08` | Workers Celery + Celery Beat e Endpoint de Sync / Mock Ingest | Sprint 2 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-06 validados (Celery+Beat JSON-only, POST /api/v1/ingestion/sync 200/202/403/422/503, sync mock idempotente PG16, 53/53 pytest, ruff, mypy strict e Docker build OK). |
| `T-09` | Motor de Risk Score Dinâmico e CRUD de Criticidade de Ativos | Sprint 3 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-05 validados (RiskScoreService fórmula oficial + override spike >= 85, CRUD GET/PATCH /api/v1/entities com recálculo automático em PG16, 72/72 pytest, ruff e mypy strict OK). |
| `T-10` | API de Triagem (Inbox Priorizada, Detalhes e Fechamento) | Sprint 3 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-05 validados (GET /api/v1/alerts ordenado por risk_score DESC com filtros e escape LIKE, GET /api/v1/alerts/{id}, POST /api/v1/alerts/{id}/triage claim/close/reopen/escalate persistido em triage_history no PG16, 76/76 pytest, ruff e mypy strict OK). |
| `T-11` | Serviço de Trilha de Auditoria Imutável (`audit_logs`) | Sprint 3 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-05 validados (AuditService SHA-256 com pg_advisory_xact_lock e sync de IDENTITY, integração atômica em triagem/entidades, GET /api/v1/audit-logs e /verify detectando adulteração e concorrência no PG16, 83/83 pytest, ruff e mypy strict OK). |
| `T-12` | Frontend — Inbox de Triagem Priorizada e Detalhe do Alerta | Sprint 3 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-05 validados (cliente alerts-api.ts com type guards sem any, rotas /inbox e /inbox/[id], badges de Risk Score/ferramenta/spike, OCSF/raw colapsáveis, fluxo claim/close/reopen, typecheck, eslint max-warnings=0 e next build OK). |
| `T-13` | Fingerprint Determinístico (SHA-256) e Motor de `learned_rules` (Camada 1) | Sprint 4 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-05 validados (fingerprint.py invariante a PID/UUID/portas efêmeras, LearnedRuleRepository, Layer1LearningService com TTL 30/60/90d, promoção automática pós-3 fechamentos benign/FP com bloqueio por TP, roteamento para expected_baseline com -30 no Risk Score no PG16, 88/88 pytest, ruff e mypy strict OK). |
| `T-14` | Detecção de Quebra de Baseline (Spike Detection) | Sprint 4 | `[x] Aprovada` | Concluída | 2026-11-24: CA-01..CA-05 validados (SpikeDetectorService ZSET deslizante no Redis 7, override score >= 85 + fila triage + spike.detected em audit_logs na quebra de baseline, propagação em IngestionService/API/worker com fail-safe, 92/92 pytest em PG16+Redis, ruff e mypy strict OK). |
| `T-15` | Job de Expiração de TTL e API da Fila "Comportamento Esperado" | Sprint 4 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-05 validados (Celery Beat expire_learned_rules JSON-only com auditoria SHA-256, GET /api/v1/alerts/expected com metadados de TTL em lote, POST /api/v1/alerts/{id}/reopen restaurando risk_score para triagem no PG16+Redis, 96/96 pytest, ruff e mypy strict OK). |
| `T-16` | Frontend — Fila "Comportamento Esperado", Indicadores de TTL e Alertas de Spike | Sprint 4 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-05 validados (rota /expected via GET /api/v1/alerts/expected, TtlRemainingBadge com contagem de dias, ReopenAlertModal via POST /reopen, SpikeAlertBanner e destaque vermelho na Inbox e Detalhe, typecheck, eslint max-warnings=0 e next build OK). |
| `T-17` | Motor de Correlação Cross-Tool no Worker | Sprint 5 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-05 validados (CorrelationService com janela 60m, lock transacional pg_advisory_xact_lock, allowlist is_correlatable, merge de incidentes com incident.merged, recálculo de Bônus de Correlação + risk_score_max em PG16 concorrente, 100/100 pytest, ruff e mypy strict OK). |
| `T-18` | API e Frontend de Incidentes Correlacionados | Sprint 5 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-05 validados (GET/POST /api/v1/incidents com timeline cronológica multi-ferramenta, shared_entities e propagação de triagem + auditoria SHA-256 no PG16, frontend /incidents e /incidents/[id], 102/102 pytest, ruff, mypy strict, typecheck, eslint e next build OK). |
| `T-19` | Motor de Aprendizado Camada 2 Vetorial (`pgvector` + Embeddings Locais) | Sprint 5 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-06 validados (EmbeddingService 384d 100% on-premise, EmbeddingRepository HNSW cosine no pgvector, redução suave +15/-15 sem suprimir triage e com bloqueio por TP, reindexação pós-fechamento, GET /api/v1/alerts/{id}/similar, 108/108 pytest sem warnings, ruff e mypy strict OK). |
| `T-20` | Frontend — Painel "Memória do SOC" no Detalhe do Alerta | Sprint 5 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-05 validados (SocMemoryPanel com percentual de similaridade, classificação anterior, analista e justificativa histórica, fetchSimilarAlerts tipado em alerts-api.ts com loading/error/empty, integração em /inbox/[id] e /incidents/[id], typecheck, eslint max-warnings=0 e next build OK). |
| `T-21` | API e Frontend de Governança de Regras Aprendidas | Sprint 6 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-06 validados (RBAC fail-closed 403 para N1 e em production, /api/v1/learned-rules approve/renew 30-60-90d, spike-config e revoke com auditoria SHA-256 em audit_logs, tela /rules no Next.js, 111/111 pytest em PG16+Redis, ruff, mypy strict, typecheck, eslint e next build OK). |
| `T-22` | Relatório de Tuning na Origem (QRadar, Trend Vision One e Wazuh) | Sprint 6 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-06 validados (ReportRepository, TuningReportService com economia estimada e neutralização anti-CSV Formula Injection =/+/-/@/tab/CR, GET /api/v1/reports/tuning JSON/CSV com nosniff, tela /reports/tuning, 124/124 pytest em PG16+Redis, ruff, mypy strict, typecheck, eslint e next build OK). |
| `T-23` | Autenticação (Local Argon2id/JWT + AD/LDAP + OIDC/SSO), RBAC e LGPD | Sprint 6 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-07 validados (Argon2id + JWT com rotação e revogação Redis, adaptadores Local/AD-LDAP/OIDC-SSO offline, /api/v1/auth/* auditado em audit_logs, RBAC global nos routers com HTTP 401/403, LGPD mask_pii_payload em logs e raw_payload, tela /login + SessionBadge, 128/128 pytest em PG16+Redis, ruff, mypy strict, typecheck, eslint e next build OK). |
| `T-24` | Hardening Final AppSec, OWASP Checklist e Guia de Deploy On-Premise | Sprint 6 | `[x] Aprovada` | Concluída | 2026-11-25: CA-01..CA-06 validados (SecurityHeadersMiddleware + HSTS prod + CSP Next.js, RateLimitMiddleware 429 + Retry-After, CORS estrito, pip check OK, npm audit --omit=dev registrado em next/postcss, docs/DEPLOY-ON-PREMISE.md com Checklist OWASP Top 10/LGPD, 131/131 pytest em PG16+Redis sem warnings, ruff, mypy strict, typecheck, eslint e next build OK). |
