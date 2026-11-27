<div align="center">
  <img src="src/img/inunguislogo.png" alt="Inunguis SOAR" width="660" />

  <h1>Inunguis SOAR</h1>

  <p>
    Plataforma <strong>100% On-Premise</strong> de Triagem Unificada, Reconciliação de Estado e Correlação Cross-Tool para Security Operations Centers (SOC)
  </p>

  <p>
    <img src="https://img.shields.io/badge/Backend-Python%203.12%20%7C%20FastAPI-10B981?style=flat-square" alt="Python 3.12 FastAPI" />
    <img src="https://img.shields.io/badge/Frontend-Next.js%2015%20%7C%20TypeScript-18181B?style=flat-square" alt="Next.js 15 TypeScript" />
    <img src="https://img.shields.io/badge/Database-PostgreSQL%2016%20%2B%20pgvector-18181B?style=flat-square" alt="PostgreSQL 16 pgvector" />
    <img src="https://img.shields.io/badge/Workers-Celery%20%7C%20Redis%207-18181B?style=flat-square" alt="Celery Redis 7" />
    <img src="https://img.shields.io/badge/Deploy-Docker%20Compose-10B981?style=flat-square" alt="Docker Compose" />
  </p>
</div>

---

## Visão Geral & Arquitetura

O **Inunguis SOAR** consolida alertas provenientes de múltiplas ferramentas de detecção (**IBM QRadar**, **Trend Vision One** e **Wazuh Indexer**) em uma única fila priorizada, eliminando alternância manual entre consoles, reduzindo ruído recorrente de falsos positivos e mantendo espelhamento contínuo com o estado real das origens.

Todo o pipeline opera integralmente em infraestrutura local (**zero envio de alertas, payloads ou PII para LLMs/SaaS externos**):

```text
+-------------------------------------------------------------------------+
|                   1. INGESTAO MULTI-FONTE & POLLING                     |
|  IBM QRadar (Range 0-199) | Trend Vision One (nextLink) | Wazuh         |
|  Celery Beat (30s/60s) + Lock Distribuido Redis (SET NX EX + Lua)       |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|            2. NORMALIZACAO OCSF-LITE, DEDUPLICACAO & RECONCILIACAO      |
|  - Upsert idempotente por (source_tool, external_alert_id)              |
|  - Extracao de entidades pivo (IP, Host, User, Hash, Domain, URL)       |
|  - State Reconciliation segura: fecha locais encerrados na origem       |
|    (somente em status="ok" e mock=false; falhas preservam fila local)   |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|         3. RISK SCORE DINAMICO, CORRELACAO & APRENDIZADO ON-PREMISE     |
|  - Score (0-100) = Base + Criticidade Ativo + Correlacao - Historico    |
|  - Correlacao Cross-Tool (janela 60 min) em Incidentes (/incidents)     |
|  - Camada 1: Fingerprints SHA-256 + TTL (30/60/90d) + Spike Detection   |
|  - Camada 2: Memoria do SOC via pgvector HNSW (embeddings locais 384d)  |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|            4. TRIAGEM ENTERPRISE, TUNING & AUDITORIA IMUTAVEL           |
|  - Console Next.js Precision Dark Mode + Drawers laterais + Auto 30s    |
|  - Trilha append-only em audit_logs com encadeamento criptografico SHA256|
|  - Relatorios de Tuning na Origem com exportacao CSV anti-Formula Inj.  |
+-------------------------------------------------------------------------+
```

---

## Principais Recursos

### Conectores Reais & Proteção Anti-SSRF
- **IBM QRadar (`/api/siem/offenses`):** busca todas as offenses com `status=OPEN` utilizando paginação completa via header HTTP `Range: items=0-199` (até 50 páginas por ciclo), evitando truncamento silencioso da fila.
- **Trend Vision One (`/v3.0/workbench/alerts`):** consulta alertas ativos (`TMV1-Filter: investigationStatus eq 'New' or investigationStatus eq 'In Progress'`), segue paginação via `nextLink` com validação estrita de esquema/host (*same-origin* anti-SSRF) e filtra defensivamente status já encerrados.
- **Wazuh Indexer (`/wazuh-alerts-*/_search`):** autenticação básica isolada e detecção automática de configuração placeholder/ausente (`status="skipped"` limpo no worker, sem poluir logs com erros periódicos).
- **Resiliência:** timeouts explícitos (`httpx`), retry exponencial apenas para falhas transitórias (`429`/`5xx`/rede), *circuit breaker* por conector e bloqueio de redirecionamentos (`follow_redirects=False`).

### Reconciliação Automática de Estado (*State Reconciliation*)
- Espelha na `/inbox` exatamente o que permanece aberto nas fontes autoritativas (**QRadar** e **Trend Vision One**).
- Alertas locais ativos (`open`, `in_progress`, `reopened`) que deixam de constar como abertos na resposta da origem são automaticamente encerrados (`status="closed"`, `closed_at` preenchido) com justificativa `"Fechado remotamente na origem (<source_tool>)"` em `triage_history` e registro `alert.reconcile.auto_close` em `audit_logs`.
- **Fail-safe estrito:** executada apenas quando `INGESTION_MOCK_MODE=false` **e** o conector conclui o ciclo completo com `status="ok"`. Em caso de timeout, erro de rede ou HTTP `4xx`/`5xx`, a transação sofre `rollback()` e **nenhum** alerta local é fechado.
- O endpoint `/api/v1/ingestion/sync` e o botão **Sync** da barra lateral retornam `auto_closed` por fonte e `total_auto_closed`.

### Polling Distribuído com Lock no Redis
- **Celery Beat** agenda `hub_soar.ingestion.poll_connectors` no intervalo configurado em `INGESTION_POLL_INTERVAL_SECONDS` (padrão `60s`; recomendado `30s` ou `60s`).
- **Lock distribuído atômico:** cada ciclo adquire `SET inunguis:ingestion:lock <token> NX EX <ttl>` antes de consultar as APIs externas e libera apenas o próprio token via script Lua no `finally`, impedindo sobreposição de execuções caso uma origem responda mais lentamente que o intervalo do Beat.

### Interface Enterprise (Precision Dark Mode)
- Frontend **Next.js 15 (`standalone`)** com fontes **`Inter` e `JetBrains Mono` self-hosted localmente** (100% funcional sem internet em ambiente on-premise).
- **Tabelas de alta densidade** com `tabular-nums`, badges translúcidos com borda `1px`, **Slide-Over Drawers** em `/inbox`, `/expected` e `/incidents` (*Overview*, *Entities*, *SOC Memory*, *Payload JSON* com syntax highlight, *Timeline / Actions*) sem perder o contexto da fila.
- **Filtro padrão de ativos (`status=active`):** exibe imediatamente alertas `open`, `in_progress` e `reopened`, mantendo opções `Todos` e `Fechados` para auditoria histórica, além de **auto-refresh silencioso a cada 30s** quando a aba está visível (preservando o drawer aberto sem piscar a tela).

### Aprendizado Contínuo (L1/L2) & Tuning na Origem
- **Camada 1 Determinística (`/rules`, `/expected`):** gera fingerprints SHA-256 resilientes a tokens voláteis, promove regras candidatas após 3 fechamentos consistentes mediante aprovação `soc_analyst_n2` / `detection_engineer` com TTL obrigatório (`30`/`60`/`90` dias) e anulação automática via **Spike Detection** (força `risk_score >= 85` se o volume horário romper o baseline).
- **Camada 2 Vetorial ("Memória do SOC"):** consulta semântica em `pgvector` (HNSW) exibindo precedentes similares e justificativas históricas diretamente no alerta/incidente.
- **Analytics de Tuning (`/reports/tuning`):** ranqueia regras mais ruidosas por ferramenta com economia estimada e exportação CSV protegida contra *CSV Formula Injection*.

---

## Guia Rápido (Quick Start com Docker)

### 1. Configurar variáveis de ambiente
```powershell
Copy-Item .env.example .env
```
Edite o arquivo `.env` substituindo todos os valores `CHANGE_ME_*` por segredos fortes e credenciais reais de serviço (mantenha `INGESTION_MOCK_MODE=true` caso queira testar inicialmente com fixtures offline).

### 2. Subir a stack completa (`postgres`, `redis`, `backend`, `worker`, `beat`, `frontend`)
```powershell
docker compose --profile app up -d --build
```

### 3. Aplicar migrações do banco de dados (`Alembic`)
```powershell
docker compose --profile app exec backend alembic upgrade head
```

### 4. Validar saúde e disparar sync manual
- Acesse o console web em `http://localhost:3000/inbox` (ou faça login em `http://localhost:3000/login`).
- Verifique prontidão da API e dependências:
  ```powershell
  Invoke-WebRequest -Uri "http://localhost:8000/health/ready" -UseBasicParsing
  ```
- Dispare sincronização manual pelo botão **Sync** no rodapé da barra lateral da UI ou via API:
  ```powershell
  Invoke-WebRequest -Method POST -Uri "http://localhost:8000/api/v1/ingestion/sync" `
    -Headers @{ "Content-Type" = "application/json"; "Authorization" = "Bearer <SEU_JWT>" } `
    -Body '{"mode":"sync"}'
  ```

### Principais Variáveis de Ambiente

| Variável | Padrão / Exemplo | Descrição |
| :--- | :--- | :--- |
| `INGESTION_MOCK_MODE` | `false` (ou `true` p/ offline) | Alterna entre fixtures JSON locais e APIs reais |
| `INGESTION_POLL_INTERVAL_SECONDS` | `60` (ex.: `30` no `.env`) | Intervalo de execução automática do Celery Beat |
| `CONNECTOR_HTTP_TIMEOUT_SECONDS` | `15` | Timeout HTTP explícito nas chamadas aos conectores |
| `CONNECTOR_TLS_VERIFY` | `true` | Validação estrita de certificado TLS nas integrações |
| `CUSTOM_CA_BUNDLE_PATH` | `""` | Caminho opcional para CA corporativa interna |
| `QRADAR_BASE_URL` / `QRADAR_SEC_TOKEN` | `https://qradar.corp.example` | Endpoint base e token SEC do IBM QRadar |
| `TREND_V1_BASE_URL` / `TREND_V1_API_TOKEN` | `https://api.xdr.trendmicro.com` | Endpoint base e Bearer token do Trend Vision One |
| `WAZUH_INDEXER_URL` / `_USER` / `_PASSWORD` | `https://wazuh-indexer.corp.example:9200` | Credenciais do Wazuh Indexer (`skipped` se placeholder) |
| `AUTH_PROVIDER` / `JWT_SECRET_KEY` | `local` / `CHANGE_ME_...` | Autenticação Local (Argon2id), AD/LDAP ou OIDC/SSO |

Consulte [`docs/DEPLOY-ON-PREMISE.md`](docs/DEPLOY-ON-PREMISE.md) para detalhes completos de endurecimento, RBAC e operação em produção.

---

## Segurança & Governança

- **Menor Privilégio em API Keys:** utilize tokens *read-only* dedicados exclusivamente à leitura de offenses/alertas no QRadar, Trend Vision One e Wazuh. Nunca reutilize chaves administrativas.
- **RBAC Aplicado no Servidor:** papéis oficiais `soc_analyst_n1`, `soc_analyst_n2`, `detection_engineer` e `admin` validados em cada endpoint da API FastAPI; aprovação/revogação de regras e sync manual respeitam segregação de funções.
- **Trilha de Auditoria Imutável (`audit_logs`):** eventos críticos de triagem, reconciliação automática (`alert.reconcile.auto_close`), governança de regras e autenticação são gravados em modo *append-only* com encadeamento criptográfico **SHA-256** verificável via endpoint.
- **TLS & Anti-SSRF:** `CONNECTOR_TLS_VERIFY=true` habilitado por padrão (com suporte a `CUSTOM_CA_BUNDLE_PATH` para PKI interna), bloqueio de IPs loopback/link-local/metadata e `follow_redirects=False`.
- **Privacidade (LGPD):** mascaramento configurável de PII (`LGPD_PII_MASKING_ENABLED=true`) e armazenamento/inferência vetorial 100% local.
