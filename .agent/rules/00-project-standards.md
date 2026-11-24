---
trigger: always_on
---

# HUB SOAR — Padrões Obrigatórios do Projeto

Estas regras aplicam-se a todo código, teste, configuração e documentação técnica criados neste repositório.

---

## 1. Padrões de Código Backend (Python 3.12+ / FastAPI)

1. **Arquitetura em Camadas (Clean Architecture):**
   - `api/` (Routers FastAPI, validação HTTP, Auth/RBAC) → `services/` (regras de negócio puras) → `repositories/` (acesso a dados SQLAlchemy) → `models/` (ORM) e `schemas/` (DTOs Pydantic v2).
   - Proibido colocar lógica de negócio ou queries SQL diretas dentro de routers (`api/`).
2. **Tipagem Estrita:**
   - Type hints obrigatórios em todas as funções, métodos, parâmetros e retornos.
   - Compatibilidade estrita com `mypy` e `ruff`.
3. **Pydantic v2 & SQLAlchemy Async:**
   - Usar `pydantic` v2 (`BaseModel`, `model_validate`, `ConfigDict`) para todos os contratos de entrada e saída.
   - Usar exclusivamente sessões assíncronas (`AsyncSession` + `asyncpg`) na API.
4. **Logs Estruturados (`structlog`):**
   - Emitir logs em JSON estruturado com `correlation_id`.
   - **Proibido** registrar senhas, tokens JWT, API keys, hashes de credenciais, `Authorization` headers ou dados pessoais (PII) em texto claro nos logs.

---

## 2. Padrões de Código Frontend (Next.js / TypeScript / Tailwind)

1. **Next.js App Router & TypeScript Estrito:**
   - `tsconfig.json` com `"strict": true`.
   - **Proibido** usar `any` (usar tipos explícitos ou `unknown` com type guards).
2. **Resiliência de UI e UX SOC:**
   - Toda chamada à API deve tratar explicitamente estados de `loading`, `error` e `empty`.
   - Utilizar cliente HTTP centralizado em `frontend/src/lib/` com validação/tipagem de resposta.
3. **Estilização:**
   - Tailwind CSS consistente com design tokens semânticos de severidade (Crítico, Alto, Médio, Baixo) e contraste adequado.

---

## 3. Segurança by Design (AppSec & LGPD)

1. **Zero Segredos Hardcoded:**
   - Nunca commitar senhas, tokens, chaves privadas ou URLs internas sensíveis.
   - Toda variável sensível deve existir documentada em `.env.example` com valores fictícios seguros.
2. **Validação e Prevenção de Injection (OWASP A03):**
   - Toda query SQL deve ser parametrizada via SQLAlchemy ORM ou `bindparam`; proibido concatenar strings em SQL, comandos de shell ou filtros dinâmicos.
   - Exportações CSV devem neutralizar CSV Formula Injection (prefixar valores iniciados em `=`, `+`, `-`, `@`, `\t`, `\r`).
3. **Integrações Externas e Anti-SSRF (OWASP A10):**
   - Conectores (`qradar`, `trend_vision_one`, `wazuh`) devem usar `httpx` com:
     - `timeout` explícito (ex.: `15.0s`),
     - retry com backoff exponencial apenas para falhas transitórias,
     - circuit breaker,
     - `verify=True` (ou CA bundle corporativo configurado),
     - `follow_redirects=False` e validação de host/esquema para bloquear SSRF.
4. **Autenticação, RBAC e Auditoria (OWASP A01/A07/A09):**
   - Papéis oficiais: `soc_analyst_n1`, `soc_analyst_n2`, `detection_engineer`, `admin`.
   - O backend deve aplicar RBAC em toda rota protegida — nunca confiar apenas em ocultação no frontend.
   - Senhas locais usam **Argon2id**.
   - Eventos críticos de triagem, regras, spikes e acesso devem gravar em `audit_logs` (*append-only* com encadeamento SHA-256).
5. **Execução 100% On-Premise:**
   - Proibido enviar alertas, payloads brutos, PII ou embeddings para serviços externos de IA/LLM ou SaaS de terceiros.

---

## 4. Testes Automatizados e Qualidade Obrigatória

1. **Cobertura Obrigatória:**
   - Toda nova funcionalidade ou correção de bug no backend **exige** testes automatizados em `backend/tests/` (`pytest` + `pytest-asyncio`).
   - Cobrir: caminho feliz, validação de entradas inválidas (HTTP 422), controle de acesso/erro (HTTP 401/403/404) e casos de segurança aplicáveis (idempotência, SSRF, spike override, imutabilidade de auditoria).
2. **Gate Local Antes da Entrega:**
   - Backend: `pytest`, `ruff check`, `mypy`.
   - Frontend: `npm run typecheck`, `npm run lint`, `npm run build`.
3. **Convenção de Commits Semânticos:**
   - Padrão: `<tipo>(<escopo>): <descrição curta>` (ex.: `feat(triage): add dynamic risk score service`, `fix(spike): enforce minimum score 85 on baseline breach`).
