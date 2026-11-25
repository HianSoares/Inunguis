# Inunguis SOAR

Plataforma **100% On-Premise** de triagem unificada, correlação *cross-tool* e aprendizado contínuo para Security Operations Centers (SOC), integrando **IBM QRadar**, **Trend Vision One** e **Wazuh**.

## Principais Capacidades

- **Ingestão & Normalização OCSF-Lite:** Conectores resilientes (`httpx` + `tenacity` + circuit breaker + proteção anti-SSRF) com modo mock offline para testes locais e deduplicação idempotente.
- **Risk Score Dinâmico & Correlação Cross-Tool:** Fórmula transparente (`Severidade Base + Criticidade de Ativo + Bônus de Correlação - Fator Histórico`), agrupamento multi-ferramenta em incidentes (`/incidents`) e *Spike Detection* por janela deslizante no Redis.
- **Aprendizado Contínuo On-Premise:**
  - **Camada 1 Determinística (`/rules`, `/expected`):** Fingerprints SHA-256 imutáveis a tokens voláteis, promoção após 3 fechamentos consistentes com aprovação N2/Engineering e TTL obrigatório (`30`/`60`/`90` dias).
  - **Camada 2 Vetorial ("Memória do SOC"):** Embeddings locais `384d` indexados em `pgvector` HNSW sem chamadas externas, exibindo precedentes e justificativas históricas no detalhe de alertas e incidentes.
- **Tuning na Origem (`/reports/tuning`):** Ranking de regras ruidosas por ferramenta com estimativa de economia e exportação CSV protegida contra CSV Formula Injection.
- **Segurança, RBAC & LGPD (`/login`):** Autenticação **Local (Argon2id + JWT)**, **AD/LDAP** e **OIDC/SSO**, revogação distribuída em Redis, trilha imutável `audit_logs` encadeada por **SHA-256**, headers OWASP, rate limiting e mascaramento configurável de PII.

## Execução Rápida Local

1. Copie `.env.example` para `.env` e defina os segredos (`CHANGE_ME_*`).
2. Suba a infraestrutura base e execute as migrações:
   ```bash
   docker compose --env-file .env up -d --wait postgres redis
   ```
3. Consulte o guia completo de implantação e checklist OWASP Top 10 em [`docs/DEPLOY-ON-PREMISE.md`](docs/DEPLOY-ON-PREMISE.md).
