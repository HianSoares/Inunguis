# Guia Operacional de Deploy On-Premise & Checklist OWASP — Inunguis SOAR

Este documento descreve o procedimento padrão para implantar, operar e auditar o **Inunguis SOAR** integralmente em infraestrutura local (**100% On-Premise**), sem dependência de SaaS externo, serviços de LLM na nuvem ou envio de payloads para fora do perímetro corporativo.

---

## 1. Arquitetura e Pré-Requisitos de Infraestrutura

- **Sistema Operacional:** Linux x86_64 (RHEL 9 / Rocky 9 / Ubuntu 22.04+ LTS) ou host container dedicado.
- **Runtime:** Docker Engine 24+ e Docker Compose v2.
- **Componentes do Stack (`docker-compose.yml`):**
  - `postgres` (`pgvector/pgvector:pg16`): banco transacional, índices HNSW cosseno para Camada 2 vetorial e trilha imutável `audit_logs` (*append-only* com encadeamento SHA-256).
  - `redis` (`redis:7-alpine`): fila Celery, Cache/ZSET do **Spike Detection** e revogação distribuída de tokens JWT (`jti`).
  - `backend` (FastAPI / Python 3.12 non-root UID `10001`): API REST `/api/v1/*`, normalização OCSF-Lite, Risk Score dinâmico, autenticação e RBAC.
  - `worker` & `beat` (Celery): polling de conectores (QRadar, Trend Vision One, Wazuh), correlação *cross-tool* e expiração automática de TTL (`30/60/90d`).
  - `frontend` (Next.js 15 standalone non-root UID `10001`): Inbox priorizada, Detalhe do Alerta + Memória do SOC, Incidentes, Governança de Regras (`/rules`), Relatório de Tuning (`/reports/tuning`) e Autenticação (`/login`).

---

## 2. Provisionamento Seguro de Variáveis (`.env`)

1. Copie o template oficial e **jamais** versione o arquivo `.env` no Git:
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
2. Substitua **todos** os valores `CHANGE_ME_*` com segredos criptográficos gerados localmente:
   ```bash
   # Exemplo: gerar JWT_SECRET_KEY de 64 caracteres hexadecimais (256 bits)
   openssl rand -hex 32
   ```
3. Configurações críticas de produção:
   - `APP_ENV=production` (desabilita `/docs` e `/openapi.json`, exige Bearer JWT em todas as rotas protegidas, bloqueia seleção de papel via header `X-User-Role`, habilita `Strict-Transport-Security` e impõe `https://` em `CORS_ORIGINS`).
   - `CORS_ORIGINS=https://soar.corp.local` (nunca usar `*` nem `http://` não-loopback em produção).
   - `EMBEDDING_BACKEND=local_hash` (ou modelo pré-cacheado em volume local via `local_files_only=True`).
   - `LGPD_PII_MASKING_ENABLED=true` e `RAW_PAYLOAD_RETENTION_DAYS=180`.
   - `CUSTOM_CA_BUNDLE_PATH=/etc/ssl/certs/corp-root-ca.pem` quando os SIEMs/EDRs internos utilizarem PKI privada (nunca desabilitar TLS em produção).

---

## 3. Subida do Ambiente e Migração Inicial

```bash
# 1. Subir bancos base primeiro e aguardar healthchecks
docker compose up -d --wait postgres redis

# 2. Subir todo o stack aplicacional (profile app)
docker compose --profile app up -d --build

# 3. Executar migrações Alembic idempotentes (pgvector + tabelas + triggers audit_logs)
docker compose exec backend alembic upgrade head

# 4. Validar readiness das dependências
curl -fsS http://127.0.0.1:8000/health/ready
```

---

## 4. Bootstrap de Contas Administrativas (Argon2id) e SSO Corporativo

### Autenticação Local (`AUTH_PROVIDER=local`)
Crie o primeiro operador administrador diretamente via container backend utilizando o hash **Argon2id** oficial (`app.core.security.hash_password`):

```bash
docker compose exec backend python -c "
import asyncio, os
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from app.core.security import hash_password
from app.models import AuthProvider, User, UserRole

async def seed():
    engine = create_async_engine(os.environ['DATABASE_URL'])
    async with AsyncSession(engine) as s:
        s.add(User(
            username='admin.soc',
            email='admin.soc@corp.local',
            display_name='SOC Lead Admin',
            role=UserRole.ADMIN.value,
            auth_provider=AuthProvider.LOCAL.value,
            password_hash=hash_password('DEFINA_SENHA_FORTE_AQUI'),
            is_active=True,
        ))
        await s.commit()
    await engine.dispose()

asyncio.run(seed())
"
```

### Integração AD/LDAP e OIDC/SSO
- Configure `LDAP_URL`, `LDAP_BASE_DN`, `LDAP_BIND_DN` e `LDAP_BIND_PASSWORD` ou `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID` e `OIDC_CLIENT_SECRET`.
- Mapeamento automático de grupos corporativos (`map_external_groups_to_role`): `hub_soar_admins`/`soc_admins` → `admin`; `detection_engineers` → `detection_engineer`; `soc_n2` → `soc_analyst_n2`; demais → `soc_analyst_n1` (princípio do menor privilégio).

---

## 5. Proxy Reverso TLS Corporativo

Exponha apenas o proxy reverso (Nginx/HAProxy/Envoy) na porta `443` encaminhando:
- `/` → `http://127.0.0.1:3000` (Frontend Next.js)
- `/api/` e `/health` → `http://127.0.0.1:8000` (Backend FastAPI)

Mantenha o Docker Compose vinculado a `127.0.0.1` nas portas internas (`5432`, `6379`, `8000`, `3000`).

---

## 6. Rotina de Backup, Retenção LGPD e Auditoria Imutável

1. **Verificação contínua da cadeia criptográfica `audit_logs`:**
   ```bash
   curl -fsS -H "Authorization: Bearer <TOKEN_N2_OU_ADMIN>" \
     https://soar.corp.local/api/v1/audit-logs/verify
   ```
   A resposta esperada é `{"is_valid": true, ...}` confirmando ausência de adulteração (`UPDATE`/`DELETE` são bloqueados também por trigger PostgreSQL).
2. **Backup diário cifrado do PostgreSQL:** utilizar `pg_dump -Fc` armazenado em cofre local com controle de acesso restrito.
3. **Política LGPD:** manter `LGPD_PII_MASKING_ENABLED=true` para mascarar e-mails, CPFs, telefones e tokens tanto nos logs JSON (`structlog`) quanto na devolução de `raw_payload` da API.

---

## 7. Checklist OWASP Top 10 (2021) & LGPD

| Domínio | Controle Implementado no Inunguis SOAR | Evidência Técnica |
| :--- | :--- | :--- |
| **A01 — Broken Access Control** | RBAC estrito *fail-closed* nas rotas de alertas, incidentes, entidades, auditoria, ingestão, regras e relatórios; header `X-User-Role` bloqueado em produção. | `backend/app/core/rbac.py`, routers `api/v1/*.py`, `test_learned_rules_api.py`, `test_auth_rbac_lgpd.py` |
| **A02 — Cryptographic Failures** | Senhas com **Argon2id** (`Type.ID`), JWT HS256 sem chave default (`>= 32` chars obrigatórios), encadeamento **SHA-256** em `audit_logs`, TLS verificado (`verify=True`). | `backend/app/core/security.py`, `backend/app/services/audit_service.py` |
| **A03 — Injection** | 100% SQLAlchemy ORM/Core parametrizado, `_escape_like` em buscas textuais e neutralização anti-CSV Formula Injection (`=`, `+`, `-`, `@`, `\t`, `\r`). | `repositories/*.py`, `backend/app/services/tuning_report.py`, `test_tuning_report.py` |
| **A04 — Insecure Design** | TTL obrigatório (`30/60/90d`) em regras Camada 1, Spike Detection com override mínimo `>= 85`, bloqueio de supressão por `true_positive` e Camada 2 nunca suprime fila `triage`. | `learning_layer1.py`, `learning_layer2.py`, `spike_detector.py`, `risk_score.py` |
| **A05 — Security Misconfiguration** | Security headers (`CSP`, `nosniff`, `DENY`, `HSTS` em prod, `no-store` em auth/audit), CORS validado (proíbe `*` e HTTP inseguro em prod), Swagger `/docs` desabilitado em prod, containers `non-root` e `no-new-privileges`. | `backend/app/core/hardening.py`, `backend/app/main.py`, `frontend/next.config.ts`, `docker-compose.yml`, `Dockerfile` |
| **A06 — Vulnerable & Outdated Components** | Auditoria periódica via `npm audit --omit=dev` e `pip check` antes de cada release; execução offline controlada. | Executado no Gate de Release `T-24` |
| **A07 — Auth & Identification Failures** | Rotação de refresh tokens, revogação imediata de JTI no Redis no logout e `RateLimitMiddleware` (`HTTP 429`) no login e endpoints sensíveis. | `backend/app/core/security.py`, `backend/app/core/hardening.py`, `test_security_hardening.py` |
| **A08 — Software & Data Integrity Failures** | Trigger PostgreSQL bloqueando `UPDATE`/`DELETE` em `audit_logs` + verificação de cadeia SHA-256; serialização JSON-only no Celery (sem `pickle`). | `alembic/versions/20261124_0002_*.py`, `celery_app.py`, `test_audit_api.py` |
| **A09 — Security Logging & Monitoring Failures** | Logs JSON estruturados (`structlog`) com `correlation_id`, auditoria automática de logins falhos/bem-sucedidos, triagens, governança e `rate_limit_exceeded` sem vazar PII/tokens. | `backend/app/core/logging.py`, `backend/app/core/lgpd.py`, `audit_service.py` |
| **A10 — SSRF** | Conectores SIEM/EDR (`qradar`, `trend_vision_one`, `wazuh`) bloqueiam `http://` (exceto CA/on-premise configurado HTTPS), hosts `localhost`/link-local/metadata IP, redirects automáticos e aplicam circuit breaker + timeout explícito. | `backend/app/connectors/base.py`, `backend/tests/test_connectors.py` |
| **LGPD & Privacidade** | Processamento 100% On-Premise (zero chamadas externas para IA/SaaS); mascaramento configurável de CPF, e-mail, telefone e credenciais em logs e respostas de `raw_payload`. | `backend/app/core/lgpd.py`, `backend/app/services/embeddings.py`, `backend/app/services/triage_service.py` |
