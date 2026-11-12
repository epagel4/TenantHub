# TenantHub

Plataforma SaaS B2B multi-tenant de gestão de projetos. É um portfólio cujo foco é **segurança, isolamento e governança**, e não a quantidade de features.

| Serviço | Papel |
|---|---|
| `services/gateway` | Spring Cloud Gateway: única porta da API (`:8000`), rate limit por plano, API keys, saneamento de headers, CORS |
| `services/auth-server` | Spring Authorization Server: OAuth2/OIDC, JWT RS256 com JWKS rotativo, MFA, membros e API keys |
| `services/core-service` | Resource server: projetos, tarefas, comentários e anexos, com RBAC + ABAC e isolamento por RLS |
| `libs/policy` | Motor de políticas ABAC, sem dependências |
| `libs/crypto` | AES-256-GCM (segredos TOTP, chaves de assinatura, segredos de webhook) |

Documentação: [pipeline de segurança](docs/security-pipeline.md) · [modelo de ameaças](docs/threat-model.md) · [fluxos OAuth2](docs/oauth-flows.md) · [webhooks](docs/webhooks.md) · [LGPD](docs/lgpd.md) · [ADRs](docs/adr/)

## Como rodar

```bash
docker compose up -d --build --wait
infra/smoke-auth.sh && infra/smoke-core.sh && infra/smoke-gateway.sh && infra/smoke-governance.sh
./gradlew build   # testes (Testcontainers; Docker precisa estar rodando)
./ci.sh           # pipeline completo local: testes, SAST, SCA, Trivy, smoke tests e DAST
```

## Matriz de autorização

A tabela é **gerada a partir do código e validada por teste**: o `AuthorizationMatrixDocTest` falha se ela divergir dos papéis, dos escopos, das políticas ABAC ou do catálogo de endpoints. Legenda: ✅ permitido · — negado · *autor, < 24 h* = só quem criou o recurso, nas primeiras 24 horas.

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

### auth-server (membros do tenant)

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
