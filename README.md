# TenantHub

Plataforma SaaS B2B multi-tenant de gestão de projetos, construída como portfólio de backend sênior. O foco é **segurança, isolamento e governança**: as features de negócio (projetos, tarefas, comentários, anexos) são o mínimo necessário para exercitar os controles.

Java 21 · Spring Boot 3.5 · Spring Security 6.5 · Spring Authorization Server · Spring Cloud Gateway · PostgreSQL com Row-Level Security · Redis + Bucket4j · Flyway · Testcontainers · OWASP ZAP · Trivy · SpotBugs/FindSecBugs · OWASP Dependency-Check

```mermaid
flowchart LR
  SPA["SPA (demo)<br/>:5173"] -- "Authorization Code + PKCE" --> AS
  SPA -- Bearer --> GW
  INT["Integração"] -- "client_credentials / X-API-Key" --> GW
  subgraph borda
    AS["auth-server :9000<br/>OAuth2/OIDC · MFA · membros · API keys"]
    GW["gateway :8000<br/>rate limit por plano · API key→JWT · headers · CORS"]
  end
  subgraph interna["rede interna"]
    CORE["core-service<br/>RBAC+ABAC · RLS · auditoria · webhooks · LGPD"]
    PG[("PostgreSQL<br/>RLS FORCE")]
    RD[("Redis")]
    S3[("S3")]
  end
  GW --> CORE
  GW --> RD
  AS --> PG
  CORE --> PG
  CORE --> S3
  CORE -- "webhook HMAC (anti-SSRF)" --> EXT["receptor do cliente"]
```

| Módulo | Papel |
|---|---|
| `services/auth-server` | Spring Authorization Server: OAuth2/OIDC, JWT RS256 com JWKS rotativo, MFA TOTP, refresh rotativo com detecção de reuso, bloqueio progressivo, membros, API keys, LGPD da identidade |
| `services/gateway` | Spring Cloud Gateway: única porta da API, rate limit por tenant e plano (distribuído), troca de API key por JWT, saneamento de headers, CORS |
| `services/core-service` | Resource server: projetos, tarefas, comentários, anexos, webhooks, auditoria e LGPD do conteúdo; RBAC + ABAC; isolamento em três camadas |
| `libs/policy` | Motor de políticas ABAC, sem dependências |
| `libs/crypto` | AES-256-GCM (segredos TOTP, chaves de assinatura, segredos de webhook) |
| `demo/` | SPA estática que faz o fluxo PKCE no browser |

## Como rodar

Requisitos: Docker (com ~8 GB) e JDK 21 para os testes.

```bash
docker compose up -d --build --wait      # postgres, redis, s3, auth-server, core-service, gateway, demo-spa
```

- **SPA de demonstração:** <http://127.0.0.1:5173>. Escolha o tenant e entre com `alice@acme.test` (OWNER do acme), `bob@acme.test` (MEMBER do acme e VIEWER do globex) ou `carol@globex.test` (OWNER do globex). A senha de todos é `tenanthub-demo` (só dev). A página mostra as claims, chama a API pelo gateway, rotaciona o refresh e demonstra a revogação da família ao reusar o token antigo.
- **API:** `http://localhost:8000/api/**` (gateway). O core-service não tem porta no host.
- **Smoke tests contra a stack:** `infra/smoke-auth.sh && infra/smoke-core.sh && infra/smoke-gateway.sh && infra/smoke-governance.sh`

```bash
./gradlew build   # ~570 testes (Testcontainers) + SAST
./ci.sh           # pipeline completo local: testes, SAST, SCA*, Trivy, smoke tests e DAST
```

\* O SCA (Dependency-Check) exige `NVD_API_KEY` ([gratuita](https://nvd.nist.gov/developers/request-an-api-key)).

## Critérios de aceite

| Critério | Prova |
|---|---|
| Suíte de vazamento entre tenants passa 100% para todos os endpoints | `TenantLeakIT`: atacante OWNER e integração do tenant B, com `X-Tenant-Id` da vítima, contra cada endpoint do `ApiCatalog` (um handler novo fora do catálogo quebra o build). Com o filtro Hibernate **e** o RLS desligados por mutação, a suíte falha (ADR-0002) |
| Reuso de refresh token revoga toda a família | `RefreshTokenReuseIT` (inclusive uso concorrente) e `infra/smoke-auth.sh` contra a stack real |
| Plano Free limitado corretamente sob carga concorrente, com várias instâncias do gateway | `MultiInstanceRateLimitIT`: 3 instâncias, 1 Redis, 60 requisições simultâneas, cota 5 → **exatamente 5** passam. Sem o Redis, passam 15 e o teste falha (ADR-0005) |
| Pipeline bloqueia merge com vulnerabilidade alta | 4 status checks obrigatórios (SAST, SCA, Trivy, ZAP). Mutações: SQL injection → SpotBugs falha; commons-text 1.9 → Trivy falha ([security-pipeline.md](docs/security-pipeline.md)) |

## Documentação

| Documento | Conteúdo |
|---|---|
| [docs/security.md](docs/security.md) | Cada controle → ameaça → código → teste; **como eu auditaria este sistema**; checklist **OWASP ASVS 4.0.3 L2** |
| [docs/threat-model.md](docs/threat-model.md) | STRIDE: DFD, fronteiras de confiança, ativos, 49 ameaças com mitigação e prova, riscos residuais |
| [docs/oauth-flows.md](docs/oauth-flows.md) | Diagramas de sequência: Authorization Code + PKCE, login com MFA, refresh com detecção de reuso, Client Credentials, rotação de chaves |
| [docs/security-pipeline.md](docs/security-pipeline.md) | Portões do CI, critérios, supressões e riscos aceitos |
| [docs/webhooks.md](docs/webhooks.md) · [docs/lgpd.md](docs/lgpd.md) | Guia do receptor de webhooks; direitos do titular |
| ADRs | [0001 Authorization Server](docs/adr/0001-authorization-server.md) · [0002 Isolamento multi-tenant](docs/adr/0002-multi-tenant-isolation.md) · [0003 RBAC + ABAC](docs/adr/0003-rbac-abac.md) · [0004 API keys](docs/adr/0004-api-keys.md) (com o diagrama do exchange) · [0005 Rate limiting](docs/adr/0005-rate-limiting.md) |

## Matriz de autorização

A tabela é **gerada a partir do código e validada por teste**: o `AuthorizationMatrixDocTest` (core) e o `MemberMatrixDocTest` (auth-server) falham se ela divergir dos papéis, dos escopos, das políticas ABAC ou do catálogo de endpoints. Para regenerar: `./gradlew test -Dtenanthub.updateDocs=true`. Legenda: ✅ permitido · — negado · *autor, < 24 h* = só quem criou, nas primeiras 24 horas · *só o titular* = a própria pessoa (LGPD).

### core-service

<!-- authz-matrix:core:start -->
| Ação | Endpoints | VIEWER | MEMBER | ADMIN | OWNER | Integração `projects:read` | Integração `projects:write` |
|---|---|---|---|---|---|---|---|
| `PROJECT_READ` | `GET /api/projects`<br>`GET /api/projects/{project}` | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| `PROJECT_CREATE` | `POST /api/projects` | — | — | ✅ | ✅ | — | ✅ |
| `PROJECT_UPDATE` | `PUT /api/projects/{project}` | — | — | ✅ | ✅ | — | ✅ |
| `PROJECT_DELETE` | `DELETE /api/projects/{project}` | — | — | — | ✅ | — | — |
| `TASK_READ` | `GET /api/projects/{project}/tasks`<br>`GET /api/tasks/{task}` | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| `TASK_CREATE` | `POST /api/projects/{project}/tasks` | — | ✅ | ✅ | ✅ | — | ✅ |
| `TASK_UPDATE` | `PUT /api/tasks/{task}` | — | ✅ | ✅ | ✅ | — | ✅ |
| `TASK_DELETE` | `DELETE /api/tasks/{task}` | — | — | ✅ | ✅ | — | — |
| `COMMENT_READ` | `GET /api/tasks/{task}/comments` | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| `COMMENT_CREATE` | `POST /api/tasks/{task}/comments` | — | ✅ | ✅ | ✅ | — | ✅ |
| `COMMENT_UPDATE` | `PUT /api/comments/{comment}` | — | autor, < 24 h | autor, < 24 h | autor, < 24 h | — | — |
| `COMMENT_DELETE` | `DELETE /api/comments/{comment}` | — | autor, < 24 h | ✅ | ✅ | — | — |
| `COMMENT_MODERATE` | (atributo de política) | — | — | ✅ | ✅ | — | — |
| `ATTACHMENT_READ` | `GET /api/tasks/{task}/attachments`<br>`GET /api/attachments/{attachment}/download` | ✅ | ✅ | ✅ | ✅ | ✅ | — |
| `ATTACHMENT_CREATE` | `POST /api/tasks/{task}/attachments` | — | ✅ | ✅ | ✅ | — | ✅ |
| `ATTACHMENT_DELETE` | `DELETE /api/attachments/{attachment}` | — | — | ✅ | ✅ | — | — |
| `WEBHOOK_READ` | `GET /api/webhooks`<br>`GET /api/webhooks/{webhook}/deliveries` | — | — | ✅ | ✅ | — | — |
| `WEBHOOK_MANAGE` | `POST /api/webhooks`<br>`DELETE /api/webhooks/{webhook}` | — | — | ✅ | ✅ | — | — |
| `AUDIT_READ` | `GET /api/audit-events`<br>`GET /api/audit-events/verification` | — | — | ✅ | ✅ | — | — |
| `PRIVACY_EXPORT` | `GET /api/privacy/me/export` | ✅ | ✅ | ✅ | ✅ | — | — |
| `PRIVACY_ERASE` | `DELETE /api/privacy/members/{member}` | só o titular | só o titular | só o titular | ✅ | — | — |
| `PRIVACY_ADMIN` | (atributo de política) | — | — | — | ✅ | — | — |
<!-- authz-matrix:core:end -->

### auth-server (administração do tenant)

<!-- authz-matrix:members:start -->
| Ação | Endpoint | OWNER | ADMIN | MEMBER | VIEWER |
|---|---|---|---|---|---|
| `MEMBER_READ` | `GET /api/members` | ✅ | ✅ | ✅ | ✅ |
| `MEMBER_ADD` | `POST /api/members` | ✅ | só MEMBER/VIEWER | — | — |
| `MEMBER_UPDATE_ROLE` | `PUT /api/members/{userId}` | ✅, sem deixar o tenant sem OWNER | só MEMBER/VIEWER | — | — |
| `MEMBER_REMOVE` | `DELETE /api/members/{userId}` | ✅, sem deixar o tenant sem OWNER | só MEMBER/VIEWER | — | — |
| `API_KEY_READ` | `GET /api/api-keys` | ✅ | ✅ | — | — |
| `API_KEY_CREATE` | `POST /api/api-keys` | ✅ | ✅ | — | — |
| `API_KEY_REVOKE` | `DELETE /api/api-keys/{id}` | ✅ | ✅ | — | — |

Integrações (client_credentials ou API key) não gerenciam membros nem chaves.
<!-- authz-matrix:members:end -->

## Limitações conhecidas

O que um projeto de portfólio não cobre, e que está registrado como risco residual no [threat model](docs/threat-model.md#7-riscos-residuais-aceitos):

- **TLS:** o compose roda em HTTP (R-RES-01). Em produção, TLS no balanceador e cookie `Secure` (`SESSION_COOKIE_SECURE=true`).
- **Chaves:** KEKs vêm do ambiente, sem KMS/HSM (R-RES-02). Os valores padrão do `compose.yaml` são só para dev.
- **Spring Boot 3.5** está fora do suporte OSS. Três CVEs do Spring 6.2 foram aceitas com expiração por não se aplicarem ao uso; a migração para Boot 4 é recomendada (R-RES-11).
- **Sem e-mail transacional:** não há recuperação de senha self-service nem notificação de mudança de credencial (R-RES-06, decisão Q7).
- **Revogação de access token** só no fim do TTL de 5 min (R-RES-03). Mudança de papel também pode levar até 5 min para valer (R-RES-07).
- **LGPD:** a eliminação de conteúdo é por tenant (R-RES-09).
