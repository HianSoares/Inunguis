# HUB SOAR — Arquitetura do Sistema

## 1. Princípios Arquiteturais

1. **On-Premise & Air-Gap Ready:** Todos os componentes (incluindo fila, banco vetorial e modelo de embeddings) executam em containers locais sem dependência de nuvem pública ou APIs externas de IA.
2. **Ingestão Desacoplada e Assíncrona:** Conectores não escrevem diretamente nas tabelas analíticas durante requisições HTTP síncronas; toda carga passa por fila **Redis + Celery** para absorver picos e garantir resiliência.
3. **Idempotência de Ponta a Ponta:** Reprocessamentos e retentativas usam chave natural `(source_tool, external_alert_id)` e locks distribuídos/transacionais para evitar alertas ou incidentes duplicados.
4. **Segurança by Design:** Separação clara entre API, Workers, Banco e UI; validação estrita de entrada; proteção anti-SSRF em conectores; segredos apenas via variáveis de ambiente; auditoria criptograficamente encadeada.

---

## 2. Fluxo Ponta a Ponta

### 2.1 Diagrama Mermaid

```mermaid
flowchart LR
    subgraph Sources["Fontes de Detecção (ou Modo Mock)"]
        QR["IBM QRadar<br/>(Offenses + Eventos)"]
        TV1["Trend Vision One<br/>(Workbench Alerts)"]
        WZ["Wazuh<br/>(Alerts / Indexer)"]
    end

    subgraph Ingestion["Coleta & Mensageria"]
        CONN["Conectores HTTPX<br/>(Timeout + Retry + Anti-SSRF)"]
        REDIS[("Redis 7<br/>Broker + Sliding Window")]
    end

    subgraph Workers["Celery Workers (Pipeline Assíncrono)"]
        NORM["1. Normalizador<br/>(OCSF-lite + Entidades)"]
        CORR["2. Correlacionador<br/>Cross-Tool (Janela 60m)"]
        L1["3a. Aprendizado Camada 1<br/>(Fingerprint SHA-256 + TTL)"]
        SPIKE["3b. Spike Detector<br/>(Quebra de Baseline)"]
        L2["4. Aprendizado Camada 2<br/>(Embeddings Locais + pgvector)"]
        RISK["5. Motor de Risk Score<br/>Dinâmico (0-100)"]
    end

    subgraph Storage["Persistência On-Premise"]
        PG[("PostgreSQL 16 + pgvector<br/>Alertas, Incidentes, Regras,<br/>Audit Logs, Vetores HNSW")]
    end

    subgraph Presentation["Aplicação Web"]
        API["FastAPI (Python 3.12+)<br/>REST API + RBAC + Audit"]
        UI["Next.js (App Router)<br/>TypeScript + Tailwind CSS"]
    end

    QR & TV1 & WZ --> CONN
    CONN --> REDIS
    REDIS --> NORM --> CORR --> L1 --> SPIKE --> L2 --> RISK --> PG
    REDIS <--> SPIKE
    PG <--> CORR
    PG <--> L1
    PG <--> L2
    PG <--> API
    API <--> UI
```

### 2.2 Diagrama ASCII (Referência Rápida)

```text
+-------------------+     +-----------------------+     +------------------------------------------+
| Fontes / Mocks    |     | Coleta & Fila         |     | Celery Workers (Pipeline Sequencial)     |
| - IBM QRadar      | --> | Conectores HTTPX      | --> | 1. Normalizador OCSF-lite + Entidades    |
| - Trend Vision 1  |     | (Retry/CircuitBreak)  |     | 2. Correlacionador Cross-Tool (60 min)   |
| - Wazuh           |     |         |             |     | 3. Camada 1 (Fingerprint) + Spike Check  |
+-------------------+     |         v             |     | 4. Camada 2 (Embedding Local + pgvector) |
                          |      Redis 7          | <-> | 5. Risk Score Dinamico + Roteamento      |
                          | (Broker + Counters)   |     +---------------------+--------------------+
                          +-----------------------+                           |
                                                                              v
+-------------------+     +-----------------------+     +------------------------------------------+
| Analistas SOC     |     | FastAPI Backend       |     | PostgreSQL 16 + pgvector                 |
| Next.js AppRouter | <-> | RBAC + Auth (AD/OIDC) | <-> | alerts | incidents | entities | audit    |
| TypeScript + TW   |     | Audit Trail + Tuning  |     | learned_rules | alert_embeddings (HNSW)  |
+-------------------+     +-----------------------+     +------------------------------------------+
```

---

## 3. Stack Tecnológica Oficial

| Camada | Tecnologia / Biblioteca | Versão Alvo | Responsabilidade |
| :--- | :--- | :--- | :--- |
| **Linguagem Backend** | Python | `3.12+` | API, workers, conectores, motores de risco, correlação e aprendizado. |
| **API Web** | FastAPI + Uvicorn | `0.115+` | Endpoints REST assíncronos, OpenAPI, middleware de segurança e RBAC. |
| **Validação** | Pydantic v2 + pydantic-settings | `2.9+` | Schemas de entrada/saída, normalização e configuração tipada por ambiente. |
| **ORM & Migrações** | SQLAlchemy (async) + `asyncpg` + Alembic | `2.0+` | Persistência assíncrona, queries parametrizadas e versionamento do schema. |
| **Fila & Agendamento** | Celery + Celery Beat + Redis | `5.4+` / `Redis 7` | Pipeline assíncrono, polling periódico, expiração de TTL e janelas deslizantes de spike. |
| **Banco de Dados** | PostgreSQL + extensão `pgvector` | `PG 16` / `0.7+` | Dados transacionais, JSONB, auditoria imutável e busca vetorial HNSW. |
| **Embeddings Locais** | `sentence-transformers` (ONNX/CPU on-premise) | Modelo `384d` (`paraphrase-multilingual-MiniLM-L12-v2` em cache local) | Geração 100% offline de vetores para a Camada 2 ("Memória do SOC"). |
| **Cliente HTTP** | `httpx` + `tenacity` | `0.27+` / `9.0+` | Conectores com TLS verificado, timeouts explícitos, retry exponencial e circuit breaker. |
| **Qualidade & Testes** | `pytest`, `pytest-asyncio`, `ruff`, `mypy` | Atuais | Testes unitários/integração, lint, formatação e checagem estrita de tipos. |
| **Logs** | `structlog` | `24.4+` | Logs estruturados JSON com sanitização de campos sensíveis. |
| **Frontend** | Next.js (App Router), React, TypeScript, Tailwind CSS | `Next 15` / `TS 5.x` | Inbox priorizada, fila de esperados, incidentes correlacionados, memória do SOC e governança. |
| **Infraestrutura** | Docker + Docker Compose | `Compose v2` | Orquestração local on-premise (`postgres`, `redis`, `backend`, `worker`, `beat`, `frontend`). |

---

## 4. Estrutura Planejada do Repositório

```text
HUB SOAR/
├── .agent/                 # Regras globais, skills (4 papéis) e workflows
├── docs/                   # Visão, arquitetura, schema, roadmap e progresso
├── backend/
│   ├── alembic/            # Migrações versionadas do PostgreSQL
│   ├── app/
│   │   ├── api/            # Routers FastAPI, dependências Auth/RBAC e middlewares
│   │   ├── core/           # Config, logging, segurança, crypto/hash, exceções
│   │   ├── connectors/     # QRadar, Trend Vision One, Wazuh + Mock fixtures
│   │   ├── models/         # Modelos SQLAlchemy ORM
│   │   ├── repositories/   # Acesso a dados parametrizado
│   │   ├── schemas/        # Contratos Pydantic v2 (OCSF-lite, API DTOs)
│   │   ├── services/       # Risk Score, Correlação, Camada 1/2, Spike, Tuning, Audit
│   │   └── workers/        # Tasks Celery e agendamentos Celery Beat
│   ├── tests/              # Testes unitários, integração e segurança
│   ├── pyproject.toml
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── app/            # Rotas Next.js App Router
│   │   ├── components/     # Componentes UI reutilizáveis
│   │   ├── lib/            # Cliente API tipado e helpers
│   │   └── types/          # Tipos TypeScript estritos
│   ├── package.json
│   └── Dockerfile
├── docker-compose.yml
└── .env.example
```

---

## 5. Especificação do Risk Score Dinâmico (0 a 100)

### 5.1 Fórmula Oficial

```text
Risk Score = clamp(Severidade Base + Criticidade do Ativo + Bônus de Correlação - Fator Histórico, 0, 100)
```

Onde `clamp(x, 0, 100)` restringe o resultado inteiro ao intervalo `[0, 100]`.

### 5.2 Tabela de Pesos dos Componentes

| Componente | Faixa | Regra de Cálculo |
| :--- | :--- | :--- |
| **Severidade Base** | `5 a 55` | `critical = 55`, `high = 40`, `medium = 25`, `low = 10`, `info = 5`. |
| **Criticidade do Ativo** | `5 a 25` | Usa a maior criticidade entre as entidades associadas ao alerta:<br>- `tier_0` (Domain Controller, IdP/AD, Core DB, Backup): `+25`<br>- `tier_1` (Servidores Produção / DMZ): `+18`<br>- `tier_2` (Workstations Privilegiadas / VIP): `+12`<br>- `tier_3` (Workstations Padrão): `+5`<br>- `unknown` (Ativo ainda não classificado): `+8` |
| **Bônus de Correlação** | `0 a 25` | - `+10` por ferramenta distinta adicional vinculada ao mesmo incidente (0 ferramentas extras = `0`; 2 ferramentas = `+10`; 3 ferramentas = `+20`).<br>- `+5` se o incidente possuir eventos em ≥ 2 táticas distintas do MITRE ATT&CK.<br>- Teto máximo do componente: `+25`. |
| **Fator Histórico** | `-10 a +30` *(subtraído na fórmula)* | - **Match Camada 1** (`learned_rules` ativa e `spike_detected = false`): `+30` (reduz 30 pontos) e roteia para `expected_baseline`.<br>- **Match Camada 2** (similaridade cosseno `>= 0.88` com `>= 3` casos `benign_expected`/`false_positive` e sem match Camada 1): `+15` (reduz 15 pontos; permanece em `triage`).<br>- **Reincidência Maliciosa** (`>= 2` `true_positive` nos últimos 30 dias no mesmo ativo ou regra): `-10` (subtrair `-10` soma `+10` pontos ao Risk Score).<br>- Caso contrário: `0`. |

### 5.3 Regra de Override — Quebra de Baseline (Spike Detection)

Se `spike_detected = true` para o `fingerprint_hash` do alerta:
1. A regra aprendida em `learned_rules` é **ignorada** para este alerta;
2. `Fator Histórico` é forçado para `0`;
3. O campo `queue_type` é forçado para `triage`;
4. `Risk Score = max(Risk Score calculado, 85)` (garantindo prioridade **Crítico**).

### 5.4 Faixas de Prioridade Resultantes

- **`80 – 100`**: **Crítico** (`critical`)
- **`60 – 79`**: **Alto** (`high`)
- **`35 – 59`**: **Médio** (`medium`)
- **`0 – 34`**: **Baixo** (`low`)

### 5.5 Exemplos Numéricos

1. **Ataque Correlacionado em Tier 0:** Alerta `high` (`40`) no QRadar em um Domain Controller `tier_0` (`+25`), correlacionado com alerta no Trend Vision One e Wazuh com 2 táticas MITRE (`+20 + 5 = +25`), sem histórico benigno (`0`):
   `40 + 25 + 25 - 0 = 90` (**Crítico**).
2. **Comportamento Esperado Normal (Camada 1):** Alerta `medium` (`25`) do Wazuh em servidor `tier_1` (`+18`), sem correlação (`0`), com regra ativa na Camada 1 sem spike (`Fator Histórico = +30`):
   `25 + 18 + 0 - 30 = 13` (**Baixo**, fila `expected_baseline`).
3. **Quebra de Baseline (Spike Detection):** O mesmo alerta do Exemplo 2 dispara 180 vezes em 10 minutos (baseline = 5/h, limite 3x ultrapassado -> `spike_detected = true`):
   `Fator Histórico = 0` -> `25 + 18 + 0 - 0 = 43` -> Override Spike `max(43, 85) = 85` (**Crítico**, fila `triage`).

---

## 6. Estratégia de Correlação Cross-Tool

### 6.1 Entidades Pivô e Janela Temporal
- **Tipos de entidade elegíveis para pivoteamento:** `ip`, `hostname`, `user`, `hash_sha256`, `hash_md5`.
- **Janela temporal configurável:** `CORRELATION_WINDOW_MINUTES` (padrão `60` minutos), medida sobre `event_timestamp` do alerta.
- **Allowlist de entidades não correlacionáveis:** Entidades sistêmicas altamente comuns não devem unir incidentes não relacionados (`127.0.0.1`, `::1`, `0.0.0.0`, `localhost`, `SYSTEM`, `NT AUTHORITY\SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`). A flag `is_correlatable = false` na tabela `entities` controla essa exclusão.

### 6.2 Algoritmo de Correlação no Worker
1. Ao ingerir e normalizar um alerta, extrair suas entidades correlacionáveis (`is_correlatable = true`).
2. Buscar, dentro de uma transação protegida por **advisory lock ou `SELECT ... FOR UPDATE`** sobre os incidentes candidatos, alertas ou incidentes abertos (`status IN ('open', 'in_progress')`) cujo `last_seen_at` esteja dentro de `[event_timestamp - W, event_timestamp + W]` e que compartilhem ao menos 1 entidade pivô.
3. **Caso A (Nenhum incidente compatível):** Se já existir um alerta solto de outra ferramenta (ou da mesma regra em contexto correlacionável) na janela, criar um novo `incident`; caso contrário, manter o alerta indexado para correlação futura ou criar incidente unitário conforme política da fila.
4. **Caso B (1 incidente compatível encontrado):** Vincular o novo alerta ao incidente existente em `incident_alerts`, atualizar `last_seen_at`, lista de `source_tools` envolvidas e táticas MITRE.
5. **Caso C (Múltiplos incidentes compatíveis — Merge):** Se um alerta conecta dois incidentes abertos distintos (ex.: alerta com IP do incidente A e Hostname do incidente B), consolidar no incidente mais antigo e registrar a fusão em `audit_logs`.
6. **Recálculo:** Recalcular `Risk Score` dos alertas afetados e `risk_score_max` do incidente aplicando o novo **Bônus de Correlação**.

---

## 7. Arquitetura de Segurança (On-Premise AppSec)

- **Proteção SSRF nos Conectores:** URLs base de QRadar, Trend Vision One e Wazuh são lidas apenas de configuração administrativa validada; bloqueio de redirecionamentos arbitrários (`follow_redirects=False`) e validação de esquemas (`https://` obrigatório em produção).
- **Resiliência de Rede:** `httpx.AsyncClient` com `timeout=15.0s`, `verify=True` (suporte a CA corporativa interna via `CUSTOM_CA_BUNDLE_PATH`), retry com backoff (`tenacity`) para `429/502/503/504` e circuit breaker para evitar esgotamento de workers quando uma ferramenta origem cair.
- **Segredos e Credenciais:** Zero segredos no código-fonte ou imagens Docker; senhas locais com **Argon2id**; tokens JWT assinados com chave configurável (`HS256`/`RS256`) e expiração curta.
- **Integridade de Auditoria:** Eventos críticos (fechamento de alerta, criação/aprovação/revogação de regra, disparo de spike, alteração de criticidade de ativo, login/falha de acesso) gravam em `audit_logs` com hash encadeado SHA-256.
