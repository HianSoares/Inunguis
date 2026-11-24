# HUB SOAR — Roadmap e Sprints Atômicas

O desenvolvimento do **HUB SOAR** é dividido em **6 Sprints** e **24 Tarefas Atômicas (`T-01` a `T-24`)**, cada uma planejada para execução completa pela esteira **Orquestrador → Criador → Revisor → Aprovador**.

---

## Sprint 1 — Fundação & Infraestrutura
**Objetivo:** Subir o ambiente Docker on-premise completo (PostgreSQL 16 + `pgvector`, Redis 7), skeletons tipados de Backend (FastAPI + Alembic) e Frontend (Next.js) com healthchecks e toolchain de testes/linting validada.

### `T-01`: Docker Compose, Banco com `pgvector`, Redis e `.env.example`
- **Descrição Técnica:** Criar `docker-compose.yml` com serviços `postgres` (imagem `pgvector/pgvector:pg16`), `redis` (`redis:7-alpine`), `backend`, `worker`, `beat` e `frontend` (perfis ou builds preparados), volumes persistentes, rede isolada e `.env.example` completo sem segredos reais.
- **Entregáveis:** `docker-compose.yml`, `.env.example`, `.gitignore`, script SQL de inicialização da extensão `vector`.
- **Dependências:** Nenhuma.
- **Critério de Pronto (DoD):** `docker compose config` válido; `postgres` (com `pgvector` ativo) e `redis` sobem com `healthcheck` saudável.

### `T-02`: Skeleton FastAPI, Configuração Tipada, Logging JSON e Toolchain QA
- **Descrição Técnica:** Estruturar `backend/` seguindo clean architecture (`api/`, `core/`, `services/`, `repositories/`, `models/`, `schemas/`), `pyproject.toml`, `pydantic-settings`, `structlog` JSON com sanitização de segredos, endpoint `/health` e configuração de `pytest`, `ruff` e `mypy`.
- **Entregáveis:** `backend/pyproject.toml`, `backend/Dockerfile`, `backend/app/main.py`, `backend/app/core/config.py`, `backend/app/core/logging.py`, `backend/tests/test_health.py`.
- **Dependências:** `T-01`.
- **Critério de Pronto (DoD):** `/health` responde HTTP 200; `pytest`, `ruff check` e `mypy` executam com zero erros.

### `T-03`: SQLAlchemy Async, Alembic e Healthcheck de Dependências (`/health/ready`)
- **Descrição Técnica:** Configurar engine assíncrona (`asyncpg`), `AsyncSession`, `Base` declarativa, ambiente `alembic` async e primeira migração habilitando extensão `pgvector` (`CREATE EXTENSION IF NOT EXISTS vector`). Expandir `/health/ready` para testar conectividade real com PostgreSQL e Redis.
- **Entregáveis:** `backend/app/core/database.py`, `backend/alembic.ini`, `backend/alembic/env.py`, migração inicial, testes de `/health/ready`.
- **Dependências:** `T-01`, `T-02`.
- **Critério de Pronto (DoD):** `alembic upgrade head` aplica limpo em PostgreSQL 16; `/health/ready` retorna 200 quando Postgres+Redis estão ativos e 503 quando indisponíveis.

### `T-04`: Skeleton Next.js (App Router, TypeScript Strict, Tailwind CSS)
- **Descrição Técnica:** Inicializar `frontend/` com Next.js App Router, TypeScript (`strict: true`), Tailwind CSS, layout base do HUB SOAR (sidebar/header SOC) e página inicial consumindo `/health/ready` do backend para exibir status dos serviços.
- **Entregáveis:** `frontend/package.json`, `frontend/tsconfig.json`, `frontend/Dockerfile`, layout e página de status conectada à API.
- **Dependências:** `T-02`, `T-03`.
- **Critério de Pronto (DoD):** `npm run typecheck`, `npm run lint` e `npm run build` passam sem erros; UI exibe status em tempo real da API.

---

## Sprint 2 — Ingestão & Normalização Multi-Ferramenta
**Objetivo:** Materializar o schema de dados no PostgreSQL, implementar o modelo normalizado OCSF-lite e colocar em operação os conectores QRadar, Trend Vision One e Wazuh (com Modo Mock offline funcional) via workers Celery.

### `T-05`: Models SQLAlchemy e Migração Alembic das Tabelas Core
- **Descrição Técnica:** Implementar todos os modelos ORM descritos em [03-SCHEMA-DADOS.md](./03-SCHEMA-DADOS.md) (`users`, `learned_rules`, `alerts`, `entities`, `alert_entities`, `incidents`, `incident_alerts`, `alert_embeddings`, `triage_history`, `audit_logs`) com constraints `CHECK`, `UNIQUE`, índices B-Tree/GIN/HNSW e trigger append-only em `audit_logs`.
- **Entregáveis:** Arquivos em `backend/app/models/`, migração Alembic completa e testes de schema/constraints (incluindo tentativa bloqueada de `UPDATE` em `audit_logs`).
- **Dependências:** `T-03`.
- **Critério de Pronto (DoD):** `alembic upgrade head` e `alembic downgrade` executam corretamente; testes validam constraints de `ttl_days IN (30,60,90)`, `risk_score BETWEEN 0 AND 100` e imutabilidade de `audit_logs`.

### `T-06`: Schema Normalizado OCSF-Lite, Extrator de Entidades e Ingestão Idempotente
- **Descrição Técnica:** Criar contratos Pydantic v2 de normalização OCSF-lite, serviço extrator/normalizador de entidades (`ip`, `hostname`, `user`, `hash_sha256`, `hash_md5`, `process`, `domain`, `url`) com allowlist de `is_correlatable` e repositório de ingestão idempotente via `(source_tool, external_alert_id)`.
- **Entregáveis:** `backend/app/schemas/ocsf.py`, `backend/app/services/normalizer.py`, `backend/app/repositories/alert_repo.py`, testes unitários e de integração.
- **Dependências:** `T-05`.
- **Critério de Pronto (DoD):** Reingestar o mesmo alerta não gera duplicatas; entidades são normalizadas e vinculadas em `alert_entities`.

### `T-07`: Conectores QRadar, Trend Vision One e Wazuh (Com Modo Mock Offline)
- **Descrição Técnica:** Implementar interface base de conectores (`BaseConnector`) com `httpx`, timeout explícito, retry com backoff (`tenacity`), circuit breaker e validação anti-SSRF. Implementar `QRadarConnector`, `TrendVisionOneConnector` e `WazuhConnector`, além de fixtures ricas para `INGESTION_MOCK_MODE=true`.
- **Entregáveis:** `backend/app/connectors/{base,qradar,trend_vision_one,wazuh}.py`, `backend/app/connectors/mocks/*.json`, testes com `respx`/`httpx.MockTransport` cobrindo timeouts, HTTP 429/500 e SSRF.
- **Dependências:** `T-06`.
- **Critério de Pronto (DoD):** Todos os 3 conectores normalizam corretamente payloads reais/mock; testes verificam resiliência de rede e bloqueio de URLs inválidas.

### `T-08`: Workers Celery + Celery Beat e Endpoint de Sync / Mock Ingest
- **Descrição Técnica:** Configurar Celery Worker e Celery Beat conectados ao Redis para polling agendado dos conectores e processar fila de normalização/persistência. Expor endpoint `POST /api/v1/ingestion/sync` (e ingestão mock sob demanda) protegido por configuração.
- **Entregáveis:** `backend/app/workers/celery_app.py`, `backend/app/workers/tasks_ingestion.py`, `backend/app/api/v1/ingestion.py`, testes da pipeline assíncrona.
- **Dependências:** `T-07`.
- **Critério de Pronto (DoD):** Disparar sync em Modo Mock ingere alertas de QRadar, Trend Vision One e Wazuh para o PostgreSQL sem duplicidade.

---

## Sprint 3 — Triagem, Risk Score Dinâmico & Auditoria
**Objetivo:** Calcular o Risk Score dinâmico na ingestão, disponibilizar a API e interface da Inbox de Triagem Priorizada, permitir fechamento com justificativa obrigatória e gravar trilha de auditoria encadeada.

### `T-09`: Motor de Risk Score Dinâmico e CRUD de Criticidade de Ativos
- **Descrição Técnica:** Implementar o serviço `RiskScoreService` exatamente conforme a fórmula em [02-ARQUITETURA.md](./02-ARQUITETURA.md) (`Severidade Base + Criticidade do Ativo + Bônus de Correlação - Fator Histórico`, clamped 0–100) e endpoints `GET/PATCH /api/v1/entities` para classificar ativos (`tier_0..tier_3`).
- **Entregáveis:** `backend/app/services/risk_score.py`, `backend/app/api/v1/entities.py`, testes cobrindo todas as faixas e combinações de peso.
- **Dependências:** `T-06`.
- **Critério de Pronto (DoD):** Cobertura de testes unitários para todas as faixas de severidade, tiers de ativos e limites `0` e `100`.

### `T-10`: API de Triagem (Inbox Priorizada, Detalhes e Fechamento)
- **Descrição Técnica:** Criar endpoints `GET /api/v1/alerts` (filtros por fila, severidade, ferramenta, status, busca e ordenação por `risk_score DESC`), `GET /api/v1/alerts/{id}` (payload normalizado, bruto e entidades) e `POST /api/v1/alerts/{id}/triage` (claim/close/reopen com validação de justificativa mínima de 15 caracteres e gravação em `triage_history`).
- **Entregáveis:** `backend/app/api/v1/alerts.py`, `backend/app/services/triage_service.py`, `backend/app/schemas/alert.py`, testes de integração.
- **Dependências:** `T-08`, `T-09`.
- **Critério de Pronto (DoD):** Inbox retorna alertas ordenados por `risk_score DESC`; fechamento sem justificativa válida retorna HTTP 422; histórico persistido em `triage_history`.

### `T-11`: Serviço de Trilha de Auditoria Imutável (`audit_logs`)
- **Descrição Técnica:** Implementar `AuditService` com cálculo de `entry_hash = SHA256(prev_hash | sequence | timestamp | actor | action | target | details)` usando lock transacional para preservar cadeia íntegra, integrando aos eventos de triagem e atualização de ativos, mais endpoint `GET /api/v1/audit-logs` com verificador de integridade da cadeia.
- **Entregáveis:** `backend/app/services/audit_service.py`, `backend/app/api/v1/audit.py`, testes validando encadeamento e detecção de adulteração.
- **Dependências:** `T-05`, `T-10`.
- **Critério de Pronto (DoD):** Toda operação de triagem/entidade gera registro em `audit_logs`; verificador de integridade confirma cadeia válida.

### `T-12`: Frontend — Inbox de Triagem Priorizada e Detalhe do Alerta
- **Descrição Técnica:** Construir páginas e componentes da Inbox (`queue_type=triage`), badges de Risk Score (Crítico/Alto/Médio/Baixo) e ferramenta origem (`QRadar`, `Trend V1`, `Wazuh`), filtros, página de detalhe com entidades e payload OCSF/raw colapsável, e modal de encerramento com classificação e justificativa obrigatória.
- **Entregáveis:** Páginas e componentes em `frontend/src/app/inbox/` e `frontend/src/components/alerts/`.
- **Dependências:** `T-04`, `T-10`.
- **Critério de Pronto (DoD):** `typecheck`, `lint` e `build` passam; analista visualiza inbox priorizada, abre detalhes e fecha alerta pela UI.

---

## Sprint 4 — Aprendizado Camada 1, Fila Esperados & Spike Detection
**Objetivo:** Implementar o aprendizado determinístico com TTL obrigatório (30/60/90 dias), a fila auditável de "Comportamento Esperado / Baseline" e a detecção automática de quebra de baseline (Spike Detection).

### `T-13`: Fingerprint Determinístico (SHA-256) e Motor de `learned_rules` (Camada 1)
- **Descrição Técnica:** Implementar gerador de `fingerprint_hash` canônico (sanitizando PIDs, portas efêmeras e UUIDs), avaliador de candidatos após fechamentos recorrentes `benign_expected`/`false_positive`, aplicação automática no pipeline de ingestão (`Fator Histórico = +30`, fila `expected_baseline`) e criação com `ttl_days` obrigatório em `{30, 60, 90}`.
- **Entregáveis:** `backend/app/services/fingerprint.py`, `backend/app/services/learning_layer1.py`, testes unitários de invariância de fingerprint e roteamento.
- **Dependências:** `T-10`, `T-11`.
- **Critério de Pronto (DoD):** Alertas idênticos com PIDs/portas diferentes geram mesmo `fingerprint_hash`; regra ativa roteia novo alerta para `expected_baseline` com `-30` no Risk Score.

### `T-14`: Detecção de Quebra de Baseline (Spike Detection)
- **Descrição Técnica:** Implementar `SpikeDetectorService` com janela deslizante no Redis (`ZSET` por `fingerprint_hash` nos últimos 60 min). Ao detectar `count > max(baseline_count_per_hour * spike_multiplier, spike_min_absolute)`, marcar `spike_detected = true`, anular regra aprendida para o evento, zerar `Fator Histórico`, forçar `Risk Score >= 85` e rotear para `triage` registrando em `audit_logs`.
- **Entregáveis:** `backend/app/services/spike_detector.py`, integração no pipeline worker e testes simulando rajada de alertas.
- **Dependências:** `T-13`.
- **Critério de Pronto (DoD):** Alerta abaixo do threshold vai para `expected_baseline`; rajada acima do threshold dispara `spike_detected = true`, score `>= 85` e cai na fila `triage`.

### `T-15`: Job de Expiração de TTL e API da Fila "Comportamento Esperado"
- **Descrição Técnica:** Criar task periódica no Celery Beat que expira `learned_rules` com `expires_at <= now()`, registrando auditoria. Expor listagem filtrada para `queue_type=expected_baseline` e ação de reabertura imediata (`POST /api/v1/alerts/{id}/reopen`) movendo o alerta de volta para `triage`.
- **Entregáveis:** `backend/app/workers/tasks_maintenance.py`, atualizações em `backend/app/api/v1/alerts.py`, testes de expiração TTL e reabertura.
- **Dependências:** `T-13`, `T-14`.
- **Critério de Pronto (DoD):** Regra expirada para de rotear alertas para `expected_baseline`; reabertura manual devolve alerta à fila `triage` e grava `triage_history`.

### `T-16`: Frontend — Fila "Comportamento Esperado", Indicadores de TTL e Alertas de Spike
- **Descrição Técnica:** Criar visão dedicada `/expected` para a fila `expected_baseline` com contagem de dias restantes do TTL da regra vinculada, botão "Reabrir na Triagem" e destaque visual vermelho (banner de Quebra de Baseline) nos alertas com `spike_detected = true` dentro da Inbox principal.
- **Entregáveis:** Páginas/componentes em `frontend/src/app/expected/` e badges de spike na Inbox.
- **Dependências:** `T-12`, `T-15`.
- **Critério de Pronto (DoD):** `typecheck`, `lint` e `build` passam; UI exibe fila de esperados, TTL restante e destaca spikes na Inbox.

---

## Sprint 5 — Correlação Cross-Tool & Aprendizado Camada 2 Vetorial
**Objetivo:** Correlacionar automaticamente alertas de QRadar, Trend Vision One e Wazuh em incidentes multi-ferramenta e habilitar a busca semântica on-premise ("Memória do SOC") via `pgvector`.

### `T-17`: Motor de Correlação Cross-Tool no Worker
- **Descrição Técnica:** Implementar `CorrelationService` com janela configurável (`CORRELATION_WINDOW_MINUTES=60`), matching por entidades pivô (`ip`, `hostname`, `user`, `hash_sha256`, `hash_md5`) respeitando `is_correlatable = true`, lock transacional para evitar race conditions em workers concorrentes, suporte a merge de incidentes e recálculo automático do **Bônus de Correlação**.
- **Entregáveis:** `backend/app/services/correlation.py`, integração no pipeline worker e testes concorrentes/multi-ferramenta.
- **Dependências:** `T-09`, `T-14`.
- **Critério de Pronto (DoD):** Alertas de QRadar, Trend Vision One e Wazuh compartilhando IP/Host/Usuário em ≤ 60 min são unidos em 1 incidente com bônus de correlação aplicado ao Risk Score.

### `T-18`: API e Frontend de Incidentes Correlacionados
- **Descrição Técnica:** Expor `GET /api/v1/incidents` e `GET /api/v1/incidents/{id}` (timeline cronológica multi-ferramenta, entidades compartilhadas, táticas MITRE e alertas vinculados) e `POST /api/v1/incidents/{id}/triage`. Construir telas `/incidents` e `/incidents/[id]` no Next.js.
- **Entregáveis:** `backend/app/api/v1/incidents.py`, `frontend/src/app/incidents/`, testes de API e build frontend.
- **Dependências:** `T-17`, `T-12`.
- **Critério de Pronto (DoD):** Analista visualiza incidentes agrupados com timeline unificada QRadar+Trend+Wazuh e consegue triar o incidente.

### `T-19`: Motor de Aprendizado Camada 2 Vetorial (`pgvector` + Embeddings Locais)
- **Descrição Técnica:** Implementar `EmbeddingService` 100% on-premise (`vector(384)`) gerando vetores de alertas e justificativas históricas em `alert_embeddings`, consulta HNSW por similaridade cosseno, regra de redução suave (`Fator Histórico = +15` se `>= 3` casos com similaridade `>= 0.88`, sem suprimir da fila `triage`) e endpoint `GET /api/v1/alerts/{id}/similar` ("Memória do SOC").
- **Entregáveis:** `backend/app/services/embeddings.py`, `backend/app/services/learning_layer2.py`, testes com banco vetorial/mock determinístico de embeddings.
- **Dependências:** `T-05`, `T-14`.
- **Critério de Pronto (DoD):** Busca vetorial retorna Top-K alertas semelhantes com score de similaridade e justificativas anteriores sem chamadas externas à rede.

### `T-20`: Frontend — Painel "Memória do SOC" no Detalhe do Alerta
- **Descrição Técnica:** Adicionar seção "Memória do SOC (Alertas Semelhantes)" na tela de detalhe do alerta exibindo percentual de similaridade, classificação anterior, nome do analista e justificativa histórica para apoiar a decisão N1/N2.
- **Entregáveis:** Componente `SocMemoryPanel` integrado em `frontend/src/app/inbox/[id]/` e `frontend/src/app/incidents/[id]/`.
- **Dependências:** `T-16`, `T-19`.
- **Critério de Pronto (DoD):** `typecheck`, `lint` e `build` passam; painel renderiza precedentes históricos e lida graciosamente com estado vazio.

---

## Sprint 6 — Governança, Tuning na Origem, Auth/RBAC & Hardening AppSec
**Objetivo:** Entregar governança completa de regras aprendidas, relatório acionável de tuning na origem, autenticação corporativa (Local + AD/OIDC), RBAC estrito, mascaramento LGPD e revisão final AppSec.

### `T-21`: API e Frontend de Governança de Regras Aprendidas
- **Descrição Técnica:** Criar endpoints `/api/v1/learned-rules` (listar pendentes/ativas/expiradas/revogadas, aprovar regra com seleção de TTL 30/60/90d, renovar TTL, ajustar parâmetros de spike e revogar) com restrição RBAC (`soc_analyst_n2`, `detection_engineer`, `admin`) e auditoria. Criar página `/rules` no frontend.
- **Entregáveis:** `backend/app/api/v1/learned_rules.py`, `frontend/src/app/rules/`, testes RBAC e fluxo completo de ciclo de vida.
- **Dependências:** `T-15`, `T-16`.
- **Critério de Pronto (DoD):** N1 não pode aprovar/revogar regras (HTTP 403); N2/Detection Engineer aprovam, renovam TTL e revogam com registro em `audit_logs`.

### `T-22`: Relatório de Tuning na Origem (QRadar, Trend Vision One e Wazuh)
- **Descrição Técnica:** Implementar `TuningReportService` agregando Top alertas ruidosos por `source_tool` (volume em `expected_baseline`, taxa de falso positivo/benigno, economia estimada de triagem e sugestão técnica específica de ajuste na ferramenta origem), endpoints `/api/v1/reports/tuning` com exportação CSV/JSON (protegido contra CSV Formula Injection) e tela `/reports/tuning`.
- **Entregáveis:** `backend/app/services/tuning_report.py`, `backend/app/api/v1/reports.py`, `frontend/src/app/reports/tuning/`, testes incluindo sanitização CSV.
- **Dependências:** `T-15`, `T-21`.
- **Critério de Pronto (DoD):** Relatório exibe ranking por ferramenta e exporta CSV/JSON seguros contra formula injection (`=`, `+`, `-`, `@`).

### `T-23`: Autenticação (Local Argon2id/JWT + AD/LDAP + OIDC/SSO), RBAC e LGPD
- **Descrição Técnica:** Implementar autenticação completa (`/api/v1/auth/login`, `/refresh`, `/logout`, `/me`) com Argon2id + JWT, adaptadores plugáveis para **LDAP/AD** e **OIDC/SSO**, enforcement de RBAC em todos os endpoints da API, mascaramento LGPD de PII em logs/respostas configuráveis e tela `/login` + sessão no Next.js.
- **Entregáveis:** `backend/app/core/security.py`, `backend/app/services/auth_providers.py`, `backend/app/api/v1/auth.py`, `backend/app/core/lgpd.py`, `frontend/src/app/login/`, testes de auth/RBAC/LGPD.
- **Dependências:** `T-11`, `T-21`.
- **Critério de Pronto (DoD):** Todos os endpoints protegidos exigem token válido e papel autorizado; testes comprovam bloqueio de escalação de privilégio e mascaramento PII.

### `T-24`: Hardening Final AppSec, OWASP Checklist e Guia de Deploy On-Premise
- **Descrição Técnica:** Adicionar security headers (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), rate limiting no login e endpoints sensíveis, validação rigorosa de CORS, verificação completa de vulnerabilidades (audit de dependências `pip-audit`/`npm audit`), revisão final de `audit_logs` e criação do guia operacional `docs/DEPLOY-ON-PREMISE.md`.
- **Entregáveis:** Middlewares de hardening no backend/frontend, suíte completa de testes de segurança, `docs/DEPLOY-ON-PREMISE.md`.
- **Dependências:** `T-18`, `T-20`, `T-22`, `T-23`.
- **Critério de Pronto (DoD):** Toda a suíte `pytest`, `ruff`, `mypy`, `npm run typecheck/lint/build` passa; checklist OWASP Top 10 verificado sem achados críticos ou altos.
