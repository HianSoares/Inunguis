<div align="center">
  <img src="src/img/inunguislogo.png" alt="Inunguis SOAR" width="660" />

  <h1>Inunguis SOAR</h1>

  <p>
    Plataforma <strong>100% On-Premise</strong> de Triagem Unificada, Reconciliação de Estado e Correlação Cross-Tool para Security Operations Centers (SOC)
  </p>

  <p>
    <img src="https://img.shields.io/badge/Release-v2.0.0-10B981?style=flat-square" alt="Release v2.0.0" />
    <img src="https://img.shields.io/badge/Backend-Python%203.12%20%7C%20FastAPI-10B981?style=flat-square" alt="Python 3.12 FastAPI" />
    <img src="https://img.shields.io/badge/Frontend-Next.js%2015%20%7C%20TypeScript-18181B?style=flat-square" alt="Next.js 15 TypeScript" />
    <img src="https://img.shields.io/badge/Database-PostgreSQL%2016%20%2B%20pgvector-18181B?style=flat-square" alt="PostgreSQL 16 pgvector" />
    <img src="https://img.shields.io/badge/Workers-Celery%20%7C%20Redis%207-18181B?style=flat-square" alt="Celery Redis 7" />
    <img src="https://img.shields.io/badge/Deploy-Docker%20Compose-10B981?style=flat-square" alt="Docker Compose" />
  </p>
</div>

---

## Instalação Rápida (1 Comando)

Suba a stack completa (**PostgreSQL + pgvector**, **Redis**, **FastAPI**, **Celery Worker/Beat** e **Next.js**) em poucos minutos:

**Windows (PowerShell):**
```powershell
irm https://raw.githubusercontent.com/HianSoares/Inunguis/main/scripts/install.ps1 | iex
```

**Linux / macOS (Bash):**
```bash
curl -fsSL https://raw.githubusercontent.com/HianSoares/Inunguis/main/scripts/install.sh | bash
```

**O que o instalador faz automaticamente:**
- **Validação Pré-voo:** verifica Docker ativo, Docker Compose v2 e disponibilidade das portas `3000` e `8000`.
- **Download Automático:** clona o repositório (ou baixa o pacote ZIP caso `git` não esteja instalado) em `./Inunguis`.
- **Segredos & Wizard Opcional:** gera automaticamente senhas fortes e chave JWT em `.env`, e oferece um wizard interativo para conectar **IBM QRadar**, **Trend Vision One** e **Wazuh Indexer**.
- **Deploy & Migrações:** constrói as imagens, aguarda o healthcheck do backend e aplica `alembic upgrade head`.

> **Sem chaves de API agora?** Sem problema: basta pressionar `ENTER` para pular todas as integrações no wizard. O instalador configura `INGESTION_MOCK_MODE=true` automaticamente e sobe a plataforma em **Modo Demo** com alertas simulados prontos para testar.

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
|  - Enriquecimento IOC (Threat Intel 24h) + AD Read-Only + Playbooks     |
+------------------------------------+------------------------------------+
                                     |
                                     v
+-------------------------------------------------------------------------+
|            4. TRIAGEM ENTERPRISE, RESPOSTA & AUDITORIA IMUTAVEL         |
|  - Console Next.js Precision Dark Mode + Drawers + Metricas (/metrics)  |
|  - Write-Back bidirecional + Contencao Rapida + Notificacoes Cirurgicas |
|  - SSO Corporativo Keycloak (OIDC/PKCE) + RBAC + Audit Log SHA-256      |
+-------------------------------------------------------------------------+
```

---

## Principais Recursos (v2.0.0)

### Conectores Reais & Proteção Anti-SSRF
- **IBM QRadar (`/api/siem/offenses`):** busca todas as offenses com `status=OPEN` utilizando paginação completa via header HTTP `Range: items=0-199` (até 50 páginas por ciclo), evitando truncamento silencioso da fila.
- **Trend Vision One (`/v3.0/workbench/alerts`):** consulta alertas ativos (`TMV1-Filter: investigationStatus eq 'New' or investigationStatus eq 'In Progress'`), segue paginação via `nextLink` com validação estrita de esquema/host (*same-origin* anti-SSRF) e filtra defensivamente status já encerrados.
- **Wazuh Indexer (`/wazuh-alerts-*/_search`):** cliente OpenSearch REST com autenticação básica isolada, filtro por `WAZUH_MIN_RULE_LEVEL`, normalização OCSF-lite e detecção automática de configuração placeholder/ausente (`status="skipped"`).
- **Resiliência:** timeouts explícitos (`httpx`), retry exponencial apenas para falhas transitórias (`429`/`5xx`/rede), *circuit breaker* por conector e bloqueio de redirecionamentos (`follow_redirects=False`).

### Reconciliação Automática de Estado (*State Reconciliation*) & Polling Distribuído
- Espelha na `/inbox` exatamente o que permanece aberto nas fontes autoritativas (**QRadar** e **Trend Vision One**), fechando automaticamente alertas locais encerrados na origem (`alert.reconcile.auto_close`) somente quando `INGESTION_MOCK_MODE=false` e `status="ok"`.
- **Celery Beat** agenda `hub_soar.ingestion.poll_connectors` no intervalo `INGESTION_POLL_INTERVAL_SECONDS` com **lock distribuído atômico no Redis** (`SET ... NX EX` + script Lua) para evitar sobreposição entre ciclos.

### Write-Back Bidirecional & Notificações Cirúrgicas
- **Write-Back Bidirecional (`WRITEBACK_ENABLED`):** ao encerrar um alerta no Inunguis, propaga o fechamento e nota de justificativa para o **IBM QRadar** (com razão de fechamento mapeada) e **Trend Vision One** (falha remota não bloqueia a triagem local e registra erro auditável).
- **Notificações Cirúrgicas (`NOTIFICATIONS_ENABLED`):** dispara alertas críticos ou incidentes cross-tool para **Microsoft Teams** (Adaptive Cards) e **Telegram** (com sanitização anti-injection e *rate limiting*).

### Threat Intelligence, Contexto AD & Memória Semântica (`pgvector`)
- **Threat Intelligence com Cache Redis 24h (`THREAT_INTEL_ENABLED`):** enriquecimento plugável via **AbuseIPDB**, **VirusTotal** e **GreyNoise** diretamente no Drawer lateral.
- **Contexto Active Directory Read-Only (`AD_ENRICHMENT_ENABLED`):** consulta atributos organizacionais via LDAP/LDAPS e destaca contas pertencentes a grupos privilegiados (`Domain Admins`, etc.).
- **Aprendizado Contínuo (L1/L2) & Tuning:** fingerprints SHA-256 com TTL (`30`/`60`/`90` dias), **Spike Detection** (força `risk_score >= 85`), busca vetorial em `pgvector` HNSW ("Casos Similares") e relatórios `/reports/tuning` com exportação CSV protegida contra *CSV Formula Injection*.

### Motor de Playbooks (Dry-Run) & Contenção Rápida
- **Playbooks Declarativos (`PLAYBOOKS_ENABLED`, `PLAYBOOKS_DRY_RUN=true`):** executa regras YAML/JSON em eventos de alerta/incidente com modo simulação seguro habilitado por padrão e trilha auditável de execução.
- **Contenção Rápida no Drawer (`CONTAINMENT_ENABLED`):** bloqueio de IP em Reference Set do **QRadar** e isolamento de endpoint no **Trend Vision One**, protegidos por RBAC (`soc_analyst_n2` / `admin`) e confirmação explícita.

### SSO Corporativo (Keycloak OIDC), Métricas SOC & Interface Enterprise
- **SSO OIDC / PKCE (`OIDC_ENABLED`):** login corporativo integrado ao Keycloak com validação de assinatura via JWKS e mapeamento configurável de roles para o RBAC do Inunguis.
- **Métricas SOC (`/metrics`):** cálculo automático de **MTTA**, **MTTR**, taxa de falsos positivos e distribuição de volume por fonte e severidade.
- **Precision Dark Mode (Next.js 15):** fontes **`Inter` e `JetBrains Mono` self-hosted localmente** (100% offline), tabelas densas com `tabular-nums`, *Slide-Over Drawers* e auto-refresh silencioso a cada 30s.

---

## Instalação Manual e Operação

<details>
<summary><strong>Instalação Manual (passo a passo)</strong> — clique para expandir</summary>

### 1. Configurar variáveis de ambiente
```powershell
Copy-Item .env.example .env
```
Edite o arquivo `.env` substituindo os valores `CHANGE_ME_*` por segredos fortes e credenciais reais de serviço (mantenha `INGESTION_MOCK_MODE=true` caso queira testar com fixtures offline).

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
| `INGESTION_MOCK_MODE` | `true` (ou `false` em prod) | Alterna entre fixtures JSON locais e APIs reais |
| `INGESTION_POLL_INTERVAL_SECONDS` | `60` | Intervalo de execução automática do Celery Beat |
| `QRADAR_BASE_URL` / `QRADAR_SEC_TOKEN` | `https://qradar.corp.example` | Endpoint base e token SEC do IBM QRadar |
| `TREND_V1_BASE_URL` / `TREND_V1_API_TOKEN` | `https://api.xdr.trendmicro.com` | Endpoint base e Bearer token do Trend Vision One |
| `WAZUH_INDEXER_URL` / `_USER` / `_PASSWORD` | `https://wazuh-indexer.corp.example:9200` | Credenciais do Wazuh Indexer (`skipped` se placeholder) |
| `WRITEBACK_ENABLED` / `CONTAINMENT_ENABLED` | `false` | Habilita fechamento na origem e ações de contenção |
| `THREAT_INTEL_ENABLED` / `AD_ENRICHMENT_ENABLED` | `false` | Habilita APIs de Threat Intel e consultas AD LDAP |
| `PLAYBOOKS_ENABLED` / `PLAYBOOKS_DRY_RUN` | `false` / `true` | Motor declarativo YAML/JSON (simulação segura por padrão) |
| `OIDC_ENABLED` / `OIDC_ISSUER_URL` | `false` / Keycloak realm | Login corporativo OIDC + PKCE com mapeamento RBAC |
| `AUTH_PROVIDER` / `JWT_SECRET_KEY` | `local` / `CHANGE_ME_...` | Autenticação Local (Argon2id), AD/LDAP ou OIDC/SSO |

</details>

Consulte [`docs/DEPLOY-ON-PREMISE.md`](docs/DEPLOY-ON-PREMISE.md) para detalhes completos de endurecimento, RBAC e operação em produção.

---

## Segurança & Governança

- **Menor Privilégio em API Keys:** utilize tokens *read-only* dedicados exclusivamente à leitura de offenses/alertas quando `WRITEBACK_ENABLED=false` e `CONTAINMENT_ENABLED=false`. Nunca reutilize chaves administrativas.
- **RBAC Aplicado no Servidor:** papéis oficiais `soc_analyst_n1`, `soc_analyst_n2`, `detection_engineer` e `admin` validados em cada endpoint da API FastAPI; contenção, aprovação/revogação de regras e sync manual respeitam segregação de funções.
- **Trilha de Auditoria Imutável (`audit_logs`):** eventos críticos de triagem, reconciliação automática (`alert.reconcile.auto_close`), contenção, playbooks, governança de regras e autenticação são gravados em modo *append-only* com encadeamento criptográfico **SHA-256** verificável via endpoint.
- **TLS & Anti-SSRF:** `CONNECTOR_TLS_VERIFY=true` habilitado por padrão (com suporte a `CUSTOM_CA_BUNDLE_PATH` para PKI interna), bloqueio de IPs loopback/link-local/metadata e `follow_redirects=False`.
- **Privacidade (LGPD):** mascaramento configurável de PII (`LGPD_PII_MASKING_ENABLED=true`) e armazenamento/inferência vetorial 100% local.
