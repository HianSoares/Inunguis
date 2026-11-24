# HUB SOAR — Schema de Dados e Normalização (OCSF-Lite)

## 1. Modelo Normalizado Inspirado em OCSF

O HUB SOAR adota um subconjunto pragmático do **Open Cybersecurity Schema Framework (OCSF)** (classes *Security Finding* / *Detection Finding*) para unificar eventos heterogêneos de **IBM QRadar**, **Trend Vision One** e **Wazuh** sem perda do contexto original (`raw_payload`).

### Mapeamento Canônico Entre Ferramentas

| Campo HUB SOAR | IBM QRadar (`qradar`) | Trend Vision One (`trend_vision_one`) | Wazuh (`wazuh`) |
| :--- | :--- | :--- | :--- |
| `external_alert_id` | `id` (Offense ID string) | `id` (Workbench ID, ex.: `WB-...`) | `_id` / `id` do alerta no Indexer |
| `title` | `description` (resumida) / `offense_type` | `model` / `description` | `rule.description` |
| `category` | `categories[0]` | `indicatorType` / `matchedRules[0].name` | `rule.groups[0]` |
| `rule_id` | `rules[0].id` ou `offense_type` | `modelId` | `rule.id` |
| `severity` | `severity` (1–10 mapeado para info..critical) | `severity` (`critical/high/medium/low`) | `rule.level` (0–15 mapeado para info..critical) |
| `mitre_tactics` / `mitre_techniques` | Mapeamento de categorias/custom properties | `impactScope` / `indicators[].mitreMapping` | `rule.mitre.tactic` / `rule.mitre.id` |
| `event_timestamp` | `start_time` (epoch ms -> UTC) | `createdDateTime` (ISO-8601 UTC) | `timestamp` (ISO-8601 UTC) |
| `entities` | `offense_source`, `source_network`, `local_destination_address_ids`, `username` | `impactScope.entities[]` (`host`, `account`, `ip`, `file`) | `agent.name`, `agent.ip`, `data.srcip`, `data.dstuser`, `syscheck.sha256_after` |

---

## 2. Diagrama Entidade-Relacionamento (ER)

```mermaid
erDiagram
    USERS ||--o{ TRIAGE_HISTORY : "executa"
    USERS ||--o{ LEARNED_RULES : "cria_ou_aprova"
    USERS ||--o{ AUDIT_LOGS : "origina"

    INCIDENTS ||--o{ INCIDENT_ALERTS : "agrupa"
    ALERTS ||--o{ INCIDENT_ALERTS : "pertence"

    ALERTS ||--o{ ALERT_ENTITIES : "contem"
    ENTITIES ||--o{ ALERT_ENTITIES : "referenciada_em"

    ALERTS ||--o| ALERT_EMBEDDINGS : "possui_vetor"
    ALERTS ||--o{ TRIAGE_HISTORY : "recebe"
    LEARNED_RULES ||--o{ ALERTS : "roteia"

    ALERTS {
        uuid id PK
        varchar source_tool
        varchar external_alert_id
        varchar fingerprint_hash
        varchar title
        varchar category
        varchar severity
        smallint risk_score
        varchar queue_type
        varchar status
        boolean spike_detected
        uuid matched_rule_id FK
        jsonb raw_payload
        timestamptz event_timestamp
    }

    INCIDENTS {
        uuid id PK
        varchar title
        varchar status
        smallint risk_score_max
        jsonb source_tools
        jsonb mitre_tactics
        timestamptz first_seen_at
        timestamptz last_seen_at
    }

    ENTITIES {
        uuid id PK
        varchar entity_type
        varchar entity_value
        varchar criticality_tier
        boolean is_correlatable
    }

    LEARNED_RULES {
        uuid id PK
        varchar fingerprint_hash UK
        varchar source_tool
        varchar status
        smallint ttl_days
        timestamptz expires_at
        integer baseline_count_per_hour
        numeric spike_multiplier
    }

    ALERT_EMBEDDINGS {
        uuid id PK
        uuid alert_id FK
        vector embedding
        varchar model_name
    }

    TRIAGE_HISTORY {
        uuid id PK
        uuid alert_id FK
        uuid analyst_id FK
        varchar classification
        text justification
        timestamptz created_at
    }

    AUDIT_LOGS {
        uuid id PK
        uuid actor_id FK
        varchar action
        varchar target_type
        varchar prev_hash
        varchar entry_hash
        timestamptz created_at
    }
```

---

## 3. Especificação das Tabelas PostgreSQL 16 + `pgvector`

### 3.1 `users`
- **Propósito:** Identidades locais e mapeamento de contas vindas de AD/LDAP ou SSO/OIDC para controle RBAC.
- **Colunas principais:**
  - `id` (`UUID`, PK)
  - `username` (`VARCHAR(120)`, `UNIQUE NOT NULL`)
  - `email` (`VARCHAR(255)`, `UNIQUE NOT NULL`)
  - `display_name` (`VARCHAR(150)`, `NOT NULL`)
  - `role` (`VARCHAR(32)`, `NOT NULL`, `CHECK (role IN ('soc_analyst_n1', 'soc_analyst_n2', 'detection_engineer', 'admin'))`)
  - `auth_provider` (`VARCHAR(32)`, `NOT NULL DEFAULT 'local'`, `CHECK (auth_provider IN ('local', 'ldap', 'oidc'))`)
  - `external_subject` (`VARCHAR(255)`, `NULL`)
  - `password_hash` (`VARCHAR(255)`, `NULL` — obrigatório apenas quando `auth_provider = 'local'`, hash Argon2id)
  - `is_active` (`BOOLEAN`, `NOT NULL DEFAULT true`)
  - `last_login_at` (`TIMESTAMPTZ`, `NULL`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)

### 3.2 `learned_rules`
- **Propósito:** Armazenar regras de comportamento esperado da Camada 1 com TTL obrigatório e parâmetros de Spike Detection.
- **Colunas principais:**
  - `id` (`UUID`, PK)
  - `fingerprint_hash` (`CHAR(64)`, `UNIQUE NOT NULL`)
  - `source_tool` (`VARCHAR(32)`, `NOT NULL`, `CHECK (source_tool IN ('qradar', 'trend_vision_one', 'wazuh'))`)
  - `rule_name` (`VARCHAR(255)`, `NOT NULL`)
  - `pattern_summary` (`JSONB`, `NOT NULL`) — campos normalizados que originaram o fingerprint
  - `default_classification` (`VARCHAR(32)`, `NOT NULL`, `CHECK (default_classification IN ('benign_expected', 'false_positive'))`)
  - `justification_template` (`TEXT`, `NOT NULL`)
  - `status` (`VARCHAR(32)`, `NOT NULL DEFAULT 'pending_approval'`, `CHECK (status IN ('pending_approval', 'active', 'expired', 'revoked'))`)
  - `ttl_days` (`SMALLINT`, `NOT NULL`, `CHECK (ttl_days IN (30, 60, 90))`)
  - `activated_at` (`TIMESTAMPTZ`, `NULL`)
  - `expires_at` (`TIMESTAMPTZ`, `NULL`)
  - `baseline_count_per_hour` (`INTEGER`, `NOT NULL DEFAULT 5`, `CHECK (baseline_count_per_hour >= 1)`)
  - `spike_multiplier` (`NUMERIC(4,2)`, `NOT NULL DEFAULT 3.00`, `CHECK (spike_multiplier >= 1.50)`)
  - `spike_min_absolute` (`INTEGER`, `NOT NULL DEFAULT 15`, `CHECK (spike_min_absolute >= 5)`)
  - `hit_count` (`BIGINT`, `NOT NULL DEFAULT 0`)
  - `spike_count` (`INTEGER`, `NOT NULL DEFAULT 0`)
  - `created_by` (`UUID`, `FK -> users.id`)
  - `approved_by` (`UUID`, `FK -> users.id`, `NULL`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
  - `updated_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
- **Índices:** `idx_learned_rules_fingerprint_status` (`fingerprint_hash, status`), `idx_learned_rules_expires_at` (`expires_at`) `WHERE status = 'active'`.

### 3.3 `alerts`
- **Propósito:** Repositório unificado de alertas normalizados de QRadar, Trend Vision One e Wazuh.
- **Colunas principais:**
  - `id` (`UUID`, PK)
  - `source_tool` (`VARCHAR(32)`, `NOT NULL`, `CHECK (source_tool IN ('qradar', 'trend_vision_one', 'wazuh'))`)
  - `external_alert_id` (`VARCHAR(255)`, `NOT NULL`)
  - `rule_id` (`VARCHAR(128)`, `NOT NULL`)
  - `fingerprint_hash` (`CHAR(64)`, `NOT NULL`)
  - `title` (`VARCHAR(500)`, `NOT NULL`)
  - `description` (`TEXT`, `NOT NULL`)
  - `category` (`VARCHAR(120)`, `NOT NULL`)
  - `severity` (`VARCHAR(16)`, `NOT NULL`, `CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info'))`)
  - `base_severity_score` (`SMALLINT`, `NOT NULL`)
  - `asset_criticality_score` (`SMALLINT`, `NOT NULL`)
  - `correlation_bonus_score` (`SMALLINT`, `NOT NULL DEFAULT 0`)
  - `historical_factor_score` (`SMALLINT`, `NOT NULL DEFAULT 0`)
  - `risk_score` (`SMALLINT`, `NOT NULL`, `CHECK (risk_score BETWEEN 0 AND 100)`)
  - `queue_type` (`VARCHAR(32)`, `NOT NULL DEFAULT 'triage'`, `CHECK (queue_type IN ('triage', 'expected_baseline'))`)
  - `status` (`VARCHAR(32)`, `NOT NULL DEFAULT 'open'`, `CHECK (status IN ('open', 'in_progress', 'closed', 'reopened'))`)
  - `spike_detected` (`BOOLEAN`, `NOT NULL DEFAULT false`)
  - `matched_rule_id` (`UUID`, `FK -> learned_rules.id`, `NULL`)
  - `mitre_tactics` (`JSONB`, `NOT NULL DEFAULT '[]'::jsonb`)
  - `mitre_techniques` (`JSONB`, `NOT NULL DEFAULT '[]'::jsonb`)
  - `normalized_ocsf` (`JSONB`, `NOT NULL`)
  - `raw_payload` (`JSONB`, `NOT NULL`)
  - `event_timestamp` (`TIMESTAMPTZ`, `NOT NULL`)
  - `ingested_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
  - `closed_at` (`TIMESTAMPTZ`, `NULL`)
- **Constraints & Índices:**
  - `UQ (source_tool, external_alert_id)` — garante idempotência.
  - `idx_alerts_inbox` (`queue_type, status, risk_score DESC, event_timestamp DESC`).
  - `idx_alerts_fingerprint` (`fingerprint_hash, event_timestamp DESC`).
  - `idx_alerts_mitre_gin` (`GIN (mitre_tactics)`).

### 3.4 `entities` e `alert_entities`
- **Propósito:** Normalizar ativos, contas e indicadores para correlação cross-tool e cálculo da **Criticidade do Ativo**.
- **`entities`:**
  - `id` (`UUID`, PK)
  - `entity_type` (`VARCHAR(32)`, `NOT NULL`, `CHECK (entity_type IN ('ip', 'hostname', 'user', 'hash_sha256', 'hash_md5', 'domain', 'url', 'process'))`)
  - `entity_value` (`VARCHAR(512)`, `NOT NULL`) — armazenado em forma canônica (lowercase para hostname/user/hash)
  - `criticality_tier` (`VARCHAR(16)`, `NOT NULL DEFAULT 'unknown'`, `CHECK (criticality_tier IN ('tier_0', 'tier_1', 'tier_2', 'tier_3', 'unknown'))`)
  - `is_correlatable` (`BOOLEAN`, `NOT NULL DEFAULT true`)
  - `metadata` (`JSONB`, `NOT NULL DEFAULT '{}'::jsonb`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
  - `updated_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
  - `UQ (entity_type, entity_value)`
- **`alert_entities`:**
  - `alert_id` (`UUID`, `FK -> alerts.id ON DELETE CASCADE`)
  - `entity_id` (`UUID`, `FK -> entities.id ON DELETE CASCADE`)
  - `role` (`VARCHAR(32)`, `NOT NULL DEFAULT 'observed'`) — ex.: `source`, `destination`, `target_host`, `actor_user`, `file_hash`
  - `PRIMARY KEY (alert_id, entity_id, role)`

### 3.5 `incidents` e `incident_alerts`
- **Propósito:** Agrupar alertas correlacionados de uma ou múltiplas ferramentas em um incidente unificado.
- **`incidents`:**
  - `id` (`UUID`, PK)
  - `title` (`VARCHAR(500)`, `NOT NULL`)
  - `status` (`VARCHAR(32)`, `NOT NULL DEFAULT 'open'`, `CHECK (status IN ('open', 'in_progress', 'closed'))`)
  - `risk_score_max` (`SMALLINT`, `NOT NULL`, `CHECK (risk_score_max BETWEEN 0 AND 100)`)
  - `source_tools` (`JSONB`, `NOT NULL DEFAULT '[]'::jsonb`)
  - `mitre_tactics` (`JSONB`, `NOT NULL DEFAULT '[]'::jsonb`)
  - `alert_count` (`INTEGER`, `NOT NULL DEFAULT 1`)
  - `first_seen_at` (`TIMESTAMPTZ`, `NOT NULL`)
  - `last_seen_at` (`TIMESTAMPTZ`, `NOT NULL`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
  - `updated_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
- **`incident_alerts`:**
  - `incident_id` (`UUID`, `FK -> incidents.id ON DELETE CASCADE`)
  - `alert_id` (`UUID`, `FK -> alerts.id ON DELETE CASCADE`, `UNIQUE`) — cada alerta pertence a no máximo 1 incidente ativo
  - `correlation_reason` (`JSONB`, `NOT NULL`) — entidades compartilhadas e delta temporal
  - `linked_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
  - `PRIMARY KEY (incident_id, alert_id)`

### 3.6 `alert_embeddings`
- **Propósito:** Base vetorial on-premise para a Camada 2 ("Memória do SOC") usando `pgvector`.
- **Colunas principais:**
  - `id` (`UUID`, PK)
  - `alert_id` (`UUID`, `UNIQUE NOT NULL`, `FK -> alerts.id ON DELETE CASCADE`)
  - `embedding` (`VECTOR(384)`, `NOT NULL`)
  - `embedded_text` (`TEXT`, `NOT NULL`) — representação textual canônica usada na vetorização
  - `model_name` (`VARCHAR(120)`, `NOT NULL`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
- **Índice Vetorial:**
  - `CREATE INDEX idx_alert_embeddings_hnsw ON alert_embeddings USING hnsw (embedding vector_cosine_ops) WITH (m = 16, ef_construction = 64);`

### 3.7 `triage_history`
- **Propósito:** Registrar toda decisão humana de triagem, classificação, justificativa e reabertura (alimenta Camada 1, Camada 2 e Relatório de Tuning).
- **Colunas principais:**
  - `id` (`UUID`, PK)
  - `alert_id` (`UUID`, `NOT NULL`, `FK -> alerts.id ON DELETE CASCADE`)
  - `incident_id` (`UUID`, `NULL`, `FK -> incidents.id ON DELETE SET NULL`)
  - `analyst_id` (`UUID`, `NOT NULL`, `FK -> users.id`)
  - `action` (`VARCHAR(32)`, `NOT NULL`, `CHECK (action IN ('claim', 'close', 'reopen', 'escalate'))`)
  - `classification` (`VARCHAR(32)`, `NULL`, `CHECK (classification IN ('true_positive', 'benign_expected', 'false_positive', 'inconclusive'))`)
  - `justification` (`TEXT`, `NOT NULL`)
  - `previous_queue` (`VARCHAR(32)`, `NOT NULL`)
  - `new_queue` (`VARCHAR(32)`, `NOT NULL`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)

### 3.8 `audit_logs`
- **Propósito:** Trilha de auditoria imutável (append-only) com encadeamento SHA-256.
- **Colunas principais:**
  - `id` (`UUID`, PK)
  - `sequence_num` (`BIGSERIAL`, `UNIQUE NOT NULL`)
  - `actor_id` (`UUID`, `NULL`, `FK -> users.id`)
  - `actor_type` (`VARCHAR(32)`, `NOT NULL`, `CHECK (actor_type IN ('user', 'system', 'worker'))`)
  - `action` (`VARCHAR(100)`, `NOT NULL`) — ex.: `alert.closed`, `rule.approved`, `spike.triggered`, `auth.login_failed`
  - `target_type` (`VARCHAR(64)`, `NOT NULL`)
  - `target_id` (`VARCHAR(128)`, `NOT NULL`)
  - `source_ip` (`INET`, `NULL`)
  - `correlation_id` (`VARCHAR(64)`, `NULL`)
  - `details` (`JSONB`, `NOT NULL DEFAULT '{}'::jsonb`)
  - `prev_hash` (`CHAR(64)`, `NOT NULL`)
  - `entry_hash` (`CHAR(64)`, `UNIQUE NOT NULL`)
  - `created_at` (`TIMESTAMPTZ`, `NOT NULL DEFAULT now()`)
- **Proteção no Banco:** Trigger `BEFORE UPDATE OR DELETE ON audit_logs` levantando exceção (`RAISE EXCEPTION 'audit_logs is append-only'`).

---

## 4. Algoritmo de Fingerprint Determinístico (Camada 1)

Para gerar `fingerprint_hash`:
1. Normalizar para minúsculas e remover espaços excedentes de: `source_tool`, `rule_id`, `category`, `process_name` (se presente), `target_hostname` (ou classe do ativo se generalizada) e `action_signature`.
2. Substituir tokens voláteis (PIDs, portas efêmeras > 1024, timestamps e GUIDs temporários) por placeholders canônicos (`<PID>`, `<EPHEMERAL_PORT>`, `<UUID>`).
3. Serializar em JSON ordenado (`sort_keys=True`, separadores `(",", ":")`) e calcular `SHA-256` em hexadecimal (64 caracteres).

---

## 5. Exemplos de Payloads JSON Normalizados

### 5.1 IBM QRadar (`qradar`)

```json
{
  "source_tool": "qradar",
  "external_alert_id": "QR-OFF-48219",
  "rule_id": "100412",
  "fingerprint_hash": "a3f9c2e14d0b8f77e2c1b4a90d6e5f3311223344556677889900aabbccddeeff",
  "title": "Multiple Failed Logins Followed by Successful Kerberos Ticket on DC",
  "description": "Offense QRadar #48219 correlacionou 28 falhas de logon seguidas de sucesso para conta svc_backup a partir de 10.20.30.45.",
  "category": "Authentication / Brute Force",
  "severity": "high",
  "event_timestamp": "2026-11-24T14:12:08Z",
  "mitre_tactics": ["TA0006"],
  "mitre_techniques": ["T1110.001"],
  "entities": [
    {"entity_type": "ip", "entity_value": "10.20.30.45", "role": "source"},
    {"entity_type": "hostname", "entity_value": "dc01.corp.local", "role": "destination"},
    {"entity_type": "user", "entity_value": "svc_backup", "role": "actor_user"}
  ],
  "normalized_ocsf": {
    "class_uid": 2004,
    "class_name": "Detection Finding",
    "activity_name": "Create",
    "finding_info": {
      "uid": "QR-OFF-48219",
      "title": "Multiple Failed Logins Followed by Successful Kerberos Ticket on DC",
      "types": ["Credential Access"]
    },
    "observables": [
      {"name": "src_ip", "type": "IP Address", "value": "10.20.30.45"},
      {"name": "dst_host", "type": "Hostname", "value": "dc01.corp.local"},
      {"name": "user", "type": "User Name", "value": "svc_backup"}
    ]
  }
}
```

### 5.2 Trend Vision One (`trend_vision_one`)

```json
{
  "source_tool": "trend_vision_one",
  "external_alert_id": "WB-20261124-00914",
  "rule_id": "TV1-MODEL-LSASS-DUMP-02",
  "fingerprint_hash": "7b8e1102c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f",
  "title": "Suspicious LSASS Memory Access via Comsvcs.dll",
  "description": "Trend Vision One Workbench detectou processo rundll32.exe acessando memoria do lsass.exe em dc01.corp.local.",
  "category": "Credential Dumping",
  "severity": "critical",
  "event_timestamp": "2026-11-24T14:15:42Z",
  "mitre_tactics": ["TA0006"],
  "mitre_techniques": ["T1003.001"],
  "entities": [
    {"entity_type": "hostname", "entity_value": "dc01.corp.local", "role": "target_host"},
    {"entity_type": "user", "entity_value": "svc_backup", "role": "actor_user"},
    {"entity_type": "process", "entity_value": "rundll32.exe", "role": "observed"},
    {"entity_type": "hash_sha256", "entity_value": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "role": "file_hash"}
  ],
  "normalized_ocsf": {
    "class_uid": 2004,
    "class_name": "Detection Finding",
    "activity_name": "Create",
    "finding_info": {
      "uid": "WB-20261124-00914",
      "title": "Suspicious LSASS Memory Access via Comsvcs.dll",
      "types": ["Endpoint Threat"]
    },
    "process": {
      "name": "rundll32.exe",
      "cmd_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump <PID> C:\\Temp\\dump.dmp full"
    }
  }
}
```

### 5.3 Wazuh (`wazuh`)

```json
{
  "source_tool": "wazuh",
  "external_alert_id": "WZ-1732457801.99812",
  "rule_id": "92213",
  "fingerprint_hash": "19d4f8a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d10",
  "title": "Sysmon - Event 10: Process Accessed lsass.exe",
  "description": "Wazuh Agent em dc01.corp.local reportou Sysmon EventID 10 com GrantedAccess 0x1010 em lsass.exe.",
  "category": "sysmon_eid10",
  "severity": "high",
  "event_timestamp": "2026-11-24T14:15:44Z",
  "mitre_tactics": ["TA0006"],
  "mitre_techniques": ["T1003.001"],
  "entities": [
    {"entity_type": "hostname", "entity_value": "dc01.corp.local", "role": "target_host"},
    {"entity_type": "ip", "entity_value": "10.10.0.10", "role": "destination"},
    {"entity_type": "user", "entity_value": "svc_backup", "role": "actor_user"}
  ],
  "normalized_ocsf": {
    "class_uid": 2004,
    "class_name": "Detection Finding",
    "activity_name": "Create",
    "finding_info": {
      "uid": "WZ-1732457801.99812",
      "title": "Sysmon - Event 10: Process Accessed lsass.exe",
      "types": ["HIDS / Sysmon"]
    },
    "device": {
      "hostname": "dc01.corp.local",
      "ip": "10.10.0.10",
      "agent_id": "004"
    }
  }
}
```
