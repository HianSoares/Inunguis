# HUB SOAR — Visão do Produto e Requisitos

## 1. Visão Geral e Problema Resolvido

O **HUB SOAR** é uma plataforma web **100% on-premise** de **Triagem Unificada, Correlação Cross-Tool e Aprendizado Contínuo** projetada para equipes de Security Operations Center (SOC) que operam múltiplas ferramentas de detecção em paralelo: **IBM QRadar**, **Trend Vision One** e **Wazuh**.

### Problemas Operacionais Atacados
1. **Fadiga de Alertas (Alert Fatigue):** Analistas N1/N2 recebem centenas ou milhares de alertas diários repetitivos (varreduras autorizadas, backups, tarefas administrativas, falsos positivos conhecidos), reduzindo o tempo útil de resposta a ameaças reais.
2. **Fragmentação em Múltiplas Consoles:** Investigar um mesmo incidente exige alternar manualmente entre QRadar (Offenses/Eventos), Trend Vision One (Workbench Alerts/XDR) e Wazuh (Alerts/Indexer), sem visão consolidada por ativo, usuário ou endereço IP.
3. **Ausência de Memória Operacional do SOC:** Decisões e justificativas de fechamento ficam presas em tickets isolados ou na memória informal de analistas experientes. Quando um alerta semelhante reaparece semanas depois, o time reinvestiga do zero.
4. **Risco de Supressão Cega:** Regras permanentes de "ignorar alerta" criadas em SIEM/EDR escondem abusos futuros quando um comportamento legítimo sofre escalada anômala (ex.: pico repentino de execuções de um script administrativo por comprometimento de credencial).

---

## 2. Personas e Papéis (RBAC)

| Papel (`role`) | Persona | Responsabilidades Principais |
| :--- | :--- | :--- |
| `soc_analyst_n1` | Analista SOC N1 | Triagem inicial na fila priorizada, consulta à Memória do SOC, encerramento com classificação e justificativa, abertura/reabertura de alertas na fila de comportamento esperado. |
| `soc_analyst_n2` | Analista SOC N2 / N3 | Investigação de incidentes correlacionados multi-ferramenta, validação/aprovação de regras aprendidas propostas, resposta a quebras de baseline (Spike Detection) e escalonamento. |
| `detection_engineer` | Engenheiro de Detecção | Análise do Relatório de Tuning na Origem, revisão de regras aprendidas (TTL, thresholds de spike, revogação) e ajuste de regras nativas no QRadar, Trend Vision One e Wazuh. |
| `admin` | Administrador / Auditor SOC | Gestão de conectores, políticas de retenção LGPD, integração AD/OIDC, RBAC, consulta e exportação da trilha de auditoria imutável (`audit_logs`). |

---

## 3. Escopo Funcional Detalhado

### RF-01 — Ingestão Multi-Ferramenta e Modo Mock
- Conectar-se via API REST (com autenticação segura, timeout, retry com backoff exponencial e circuit breaker) às três fontes oficiais (`source_tool`):
  - `qradar`: IBM QRadar (Offenses + eventos associados via API `/api/siem/offenses` e `/api/ariel/searches`).
  - `trend_vision_one`: Trend Vision One (Workbench Alerts via `/v3.0/workbench/alerts`).
  - `wazuh`: Wazuh (Alerts/Indexer via `/_search` ou API gerencial).
- Suportar **Modo Mock (`INGESTION_MOCK_MODE=true`)** para desenvolvimento local, testes automatizados e demonstrações offline com fixtures realistas das 3 ferramentas.
- Garantir **idempotência na ingestão**: reprocessar o mesmo `(source_tool, external_alert_id)` não duplica registros.

### RF-02 — Normalização e Extração de Entidades
- Normalizar todos os alertas recebidos para um schema canônico inspirado em **OCSF simplificado**, preservando o payload bruto (`raw_payload`) para auditoria e perícia.
- Extrair e indexar automaticamente entidades pivô (`entities`): `ip`, `hostname`, `user`, `hash_sha256`, `hash_md5`, `domain`, `url` e `process`.

### RF-03 — Fila de Triagem Priorizada por Risk Score Dinâmico
- Exibir a fila `triage` ordenada por **Risk Score Dinâmico (0 a 100)** decrescente, calculado pela fórmula explícita em [02-ARQUITETURA.md](./02-ARQUITETURA.md):
  `Risk Score = clamp(Severidade Base + Criticidade do Ativo + Bônus de Correlação - Fator Histórico, 0, 100)`.
- Classificar prioridades em 4 faixas operacionais com metas de SLA:
  - **Crítico (`80–100`)**: SLA de triagem ≤ 15 minutos.
  - **Alto (`60–79`)**: SLA de triagem ≤ 1 hora.
  - **Médio (`35–59`)**: SLA de triagem ≤ 4 horas.
  - **Baixo (`0–34`)**: SLA de triagem ≤ 24 horas.
- Exigir classificação (`true_positive`, `benign_expected`, `false_positive`, `inconclusive`) e **justificativa textual obrigatória** (mínimo 15 caracteres) ao encerrar um alerta ou incidente.

### RF-04 — Motor de Aprendizado Contínuo em 2 Camadas
Baseado no histórico real de fechamento dos analistas (`triage_history`):
- **Camada 1 — Fingerprint Determinístico:**
  - Calcula `fingerprint_hash` (SHA-256) sobre campos normalizados canônicos (`source_tool`, `rule_id`, `category`, entidade/processo canônico normalizado).
  - Quando alertas com mesmo fingerprint são repetidamente fechados como `benign_expected` ou `false_positive` com justificativa válida e atingem o limiar configurável de recorrência (ou aprovação explícita N2/Detection Engineer), o sistema cria/ativa uma regra em `learned_rules`.
  - Novos alertas com match em regra ativa na Camada 1 recebem `Fator Histórico = +30` (subtração de 30 pontos no score) e são roteados para a fila `expected_baseline`, desde que não haja quebra de baseline.
- **Camada 2 — Similaridade Semântica Vetorial (`pgvector` — "Memória do SOC"):**
  - Gera embeddings locais on-premise (`vector(384)`) combinando título, descrição, técnica MITRE ATT&CK, entidades e justificativas históricas.
  - Consulta via índice HNSW (`vector_cosine_ops`) os K alertas históricos mais semelhantes (`similaridade >= 0.75`), apresentando ao analista o histórico de decisões e justificativas ("Memória do SOC").
  - Quando `similaridade >= 0.88` e houver ao menos 3 precedentes `benign_expected`/`false_positive` confirmados, aplica `Fator Histórico = +15` (reduz prioridade em 15 pontos). **Regra de segurança:** a Camada 2 sozinha **nunca** remove o alerta da fila `triage`.

### RF-05 — Fila de "Comportamento Esperado / Baseline", TTL e Spike Detection
O HUB SOAR adota a política de **Zero Descarte Cego**: nenhum alerta é apagado silenciosamente.
- **Fila `expected_baseline`:** Alertas casados por regras aprendidas ficam armazenados, auditáveis e reabríveis a qualquer momento por qualquer analista.
- **TTL Obrigatório (Expiração Programada):** Toda regra aprendida possui `ttl_days` obrigatório dentre **`30`, `60` ou `90` dias**. Ao expirar (`expires_at <= now()`), um job periódico muda seu status para `expired` e os alertas voltam automaticamente para a fila `triage`, exigindo revalidação humana.
- **Detecção de Quebra de Baseline (Spike Detection):**
  - Cada regra aprendida mantém sua taxa base esperada (`baseline_count_per_hour` e fator multiplicador configurável, padrão `3.0x` com mínimo absoluto configurável de eventos na janela).
  - Contadores em janela deslizante (Redis) monitoram ocorrências por `fingerprint_hash` em janelas curtas (ex.: 15 min / 60 min).
  - Se o volume ultrapassar o limite normal (`spike_detected = true`), o motor **ignora a regra de esperado**, aplica `Fator Histórico = 0`, força `Risk Score = max(Risk Score, 85)` (**Crítico**) e roteia imediatamente para a fila `triage` com banner explícito de **Quebra de Baseline**.

### RF-06 — Correlação Cross-Tool e Gestão de Incidentes
- Agrupar alertas de `qradar`, `trend_vision_one` e `wazuh` em um mesmo `incident` quando compartilharem entidades pivô (`ip`, `hostname`, `user`, `hash_sha256`, `hash_md5`) dentro de uma janela temporal configurável (padrão: 60 minutos).
- Ignorar entidades genéricas ruidosas via allowlist (ex.: `127.0.0.1`, `localhost`, `SYSTEM`, `NT AUTHORITY\SYSTEM`, `root` quando configurado).
- Recalcular o Risk Score considerando o **Bônus de Correlação** (+10 por ferramenta adicional distinta + +5 por progressão multi-tática MITRE ATT&CK, teto +25) e exibir uma timeline unificada multi-ferramenta.

### RF-07 — Relatório de Tuning na Origem
- Consolidar periodicamente (e sob demanda) os **Top Alertas Ruidosos** por ferramenta (`qradar`, `trend_vision_one`, `wazuh`), ordenados por volume enviado para `expected_baseline`, taxa de falso positivo/benigno e horas estimadas economizadas.
- Gerar recomendações acionáveis específicas por ferramenta (ex.: ajuste de Building Block/Rule no QRadar, Exception/Filter no Trend Vision One, `local_rules.xml` no Wazuh) com exportação em **JSON e CSV**.

### RF-08 — Governança de Regras Aprendidas
- Ciclo de vida explícito de `learned_rules`: `pending_approval` -> `active` -> `expired` ou `revoked`.
- Permitir aprovação (N2 / Detection Engineer), renovação de TTL (30/60/90 dias), ajuste de threshold de spike e revogação imediata com registro obrigatório na trilha de auditoria.

---

## 4. Requisitos Não Funcionais

| Código | Categoria | Requisito |
| :--- | :--- | :--- |
| **RNF-01** | **Execução 100% On-Premise** | Toda a stack (FastAPI, Celery, Redis, PostgreSQL/pgvector, Next.js e modelo de embeddings da Camada 2) deve rodar integralmente em infraestrutura local/air-gapped sem chamadas a LLMs externos, APIs SaaS de IA ou telemetria externa. |
| **RNF-02** | **Aderência à LGPD** | Minimização de dados pessoais; mascaramento configurável de PII (CPFs, e-mails, nomes completos em logs de aplicação e exportações não privilegiadas); política configurável de retenção/expurgo de `raw_payload` após prazo definido; controle de acesso por papel. |
| **RNF-03** | **Autenticação AD/SSO e Local** | Suporte nativo a autenticação local (Argon2id + JWT com expiração curta e refresh seguro) e adaptadores prontos para **Active Directory / LDAP (LDAPS)** e **SSO corporativo (OIDC / OAuth2)**. |
| **RNF-04** | **Autorização (RBAC)** | Aplicação estrita de permissões no backend para os 4 papéis (`soc_analyst_n1`, `soc_analyst_n2`, `detection_engineer`, `admin`). Nenhuma ação privilegiada pode depender apenas de ocultação na UI. |
| **RNF-05** | **Trilha de Auditoria Imutável** | Tabela `audit_logs` estritamente *append-only* (sem `UPDATE`/`DELETE` na camada de aplicação e protegida por trigger/permissão no banco) com encadeamento criptográfico (`prev_hash` + `entry_hash` SHA-256) para detecção de adulteração. |
| **RNF-06** | **Segurança AppSec** | Conformidade com OWASP Top 10 e OWASP API Security Top 10: validação estrita com Pydantic v2, SQL parametrizado via SQLAlchemy, proteção contra SSRF nas URLs de conectores, headers de segurança HTTP, rate limiting e zero segredos hardcoded. |
| **RNF-07** | **Desempenho e Escalabilidade** | Suportar ingestão contínua de ≥ 500 alertas/minuto nos workers assíncronos; tempo de resposta P95 < 300 ms para listagem da Inbox paginada e < 500 ms para busca vetorial HNSW em base de 100k embeddings. |
| **RNF-08** | **Observabilidade** | Logs estruturados em JSON (`structlog`) com `correlation_id`, sem vazamento de credenciais/tokens/PII, e endpoints de `/health` e `/health/ready` verificando PostgreSQL e Redis. |

---

## 5. Critérios de Sucesso e Métricas do SOC (KPIs)

1. **Redução de Ruído na Fila Principal (`triage`):** ≥ 40% dos alertas recorrentes benignos identificados e isolados na fila `expected_baseline` após 30 dias de operação assistida.
2. **Zero Incidentes Perdidos por Supressão:** 100% das regras aprendidas com TTL ≤ 90 dias e 100% dos spikes detectados reescalados automaticamente para `triage` com Risk Score ≥ 85.
3. **Ganho de MTTA/MTTR:** Redução mensurável no tempo médio de triagem via correlação automática cross-tool e recomendações da "Memória do SOC".
4. **Higienização na Origem:** Pelo menos 1 ciclo mensal de exportação do Relatório de Tuning reduzindo o volume bruto enviado por QRadar, Trend Vision One e Wazuh.
