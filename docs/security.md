# TenantHub: controles de segurança

Cada controle aponta para a ameaça que ele trata ([threat-model.md](threat-model.md)), para onde vive no código e para o teste que o prova. Os caminhos são relativos à raiz do repositório. Prefixos usados nas tabelas:

- `AS/` = `services/auth-server/src/main/java/dev/tenanthub/auth/`
- `CORE/` = `services/core-service/src/main/java/dev/tenanthub/core/`
- `GW/` = `services/gateway/src/main/java/dev/tenanthub/gateway/`
- `MIG/` = `services/core-service/src/main/resources/db/migration/`

## Arquitetura de confiança

```mermaid
flowchart LR
  B["Browser / SPA<br/>(demo em :5173)"] -->|PKCE| AS["auth-server :9000<br/>OAuth2/OIDC, MFA, membros, API keys"]
  B -->|Bearer| GW["gateway :8000<br/>rate limit, API key → JWT,<br/>saneamento de headers, CORS"]
  I["Integração"] -->|client_credentials ou X-API-Key| GW
  GW -->|revalida JWT| CORE["core-service<br/>RBAC+ABAC, RLS, auditoria, webhooks"]
  GW --> R[("Redis<br/>buckets")]
  CORE -->|"tenanthub_app<br/>(sem BYPASSRLS)"| PG[("Postgres<br/>RLS FORCE")]
  AS --> PG
  CORE -->|URL pré-assinada| S3[("S3")]
  B -.->|upload/download assinado| S3
  CORE -->|"HMAC, IP validado (anti-SSRF)"| H["Webhook do cliente"]
```

Nenhuma camada confia na anterior: o gateway valida o JWT para limitar e barrar lixo, mas o core e o auth-server **validam de novo** (E-04). O tenant vem só do `tid` do token validado, nunca de um header (S-07).

## Identidade e tokens

| Controle | Ameaças | Código | Prova |
|---|---|---|---|
| Spring Authorization Server, `iss` fixo por configuração (não vem do `Host`) | S-03 | `AS/config/AuthorizationServerConfig.java` | `AuthorizationCodeFlowIT.discoveryAdvertisesFixedIssuerAndOnlyS256` |
| JWT RS256; chaves no banco cifradas com AES-256-GCM (AAD = kid); JWKS publica a ACTIVE e as RETIRED; rotação serializada por advisory lock | S-03, S-09 | `AS/keys/SigningKeyStore.java`, `KeyRotationJob.java`, `libs/crypto/.../Aead.java` | `KeyRotationIT` |
| PKCE S256 obrigatório; `redirect_uri` exata; code de uso único (o replay revoga os tokens emitidos com ele) | S-02 | `AS/config/DemoSeeder.java` (`requireProofKey`) | `AuthorizationCodeFlowIT` (sem PKCE, `plain`, verifier errado, replay, redirect inválido) |
| Um token por tenant (`tid`, `plan`, `roles`); `sub` = UUID, sem e-mail; pertencimento conferido de novo a cada refresh | E-02, I-04 | `AS/token/TenantClaimsCustomizer.java` | `AuthorizationCodeFlowIT`, `RefreshTokenRotationIT.removedMemberCannotRefresh` |
| Refresh rotativo para cliente público (RFC 9700 §4.14.2) | S-04 | `AS/token/PublicClientRefreshTokenAuthentication.java` | `RefreshTokenRotationIT` |
| **Reuso de refresh revoga a família inteira**, inclusive em uso concorrente (a PK do histórico faz compare-and-set) | S-04 | `AS/token/RefreshTokenReuseDetector.java` | **`RefreshTokenReuseIT`** (critério de aceite) |
| Tokens no banco só como `h1:` + SHA-256; o hash nunca é aceito como token | A4 | `AS/token/HashingAuthorizationService.java` | `TokenStorageIT` |
| Client Credentials com segredo Argon2id, escopos restritos, cliente preso a um tenant | S-08, E-03 | `AS/config/DemoSeeder.java` | `ClientCredentialsFlowIT` |
| Validação do JWT nos três serviços: só RS256, só o JWKS configurado (ignora `jku`/`jwk`), `iss`, `aud`, `exp`, `nbf`, `tid` UUID | S-03, T-04 | `CORE/security/SecurityConfig.java`, `GW/SecurityConfig.java`, `AS/config/AuthorizationServerConfig.java` | `JwtValidationIT` (15 tokens maliciosos), `GatewayIT` |

## Autenticação de usuário

| Controle | Ameaças | Código | Prova |
|---|---|---|---|
| Senhas Argon2id (`{argon2}`, troca de algoritmo sem migração forçada) | S-01 | `AS/config/AuthorizationServerConfig.java` (`passwordEncoder`) | `LoginSecurityIT` |
| Bloqueio progressivo por conta (5 → 1 min, dobrando até 30 min; senha e MFA no mesmo contador; zera só após autenticação completa) | S-01, D-04 | `AS/login/LoginAttempts.java`, `LoginHandlers.java` | `LockoutIT` |
| Rate limit por IP em `POST /login` e `/mfa`, antes do Argon2 | S-01, D-03 | `AS/login/LoginRateLimitFilter.java` | `LockoutIT.tooManyLoginPostsFromOneIpGet429…` |
| Mesma resposta para senha errada, usuário inexistente e conta bloqueada | I-11 | `AS/login/LoginHandlers.java` (`GENERIC_ERROR`) | `LoginSecurityIT`, `LockoutIT` |
| MFA TOTP (RFC 6238), segredo cifrado, cada passo vale uma vez, 10 códigos de recuperação de 80 bits (só hash), sessão parcial "anônima" que não alcança o authorize | S-10 | `AS/mfa/*` | `TotpTest` (vetores do RFC), `MfaFlowIT` |
| Cadastrar ou remover MFA e eliminar a conta exigem senha (e código para remover MFA) | E-06 | `AS/mfa/MfaApiController.java`, `AS/account/AccountController.java` | `MfaFlowIT`, `AccountIT` |
| Sessão: novo id no login e no MFA; CSRF nos formulários; cookie `HttpOnly`, `SameSite=Lax` | S-11 | `AS/config/AuthorizationServerConfig.java`, `application.yml` | `LoginSecurityIT`, `MfaFlowIT` |
| CSP nas páginas de login/MFA (sem script nem estilo; `form-action` só para as origens das `redirect_uris`) | — | `AS/config/AuthorizationServerConfig.java` | `LoginSecurityIT.loginPageSendsSecurityHeaders` |

## Autorização

| Controle | Ameaças | Código | Prova |
|---|---|---|---|
| RBAC por tenant num enum só; integrações por escopo, nunca com exclusão ou administração | E-01, E-03 | `CORE/security/Role.java`, `ClientScope.java` | `RolePermissionsTest` (tabela) |
| Motor ABAC próprio: RBAC primeiro; políticas só restringem; fail-closed; motivo no 403 | E-01, E-05 | `libs/policy/.../PolicyEngine.java`, `CORE/security/AccessPolicies.java` | `PolicyEngineTest`, `AccessPoliciesTest` (tabela) |
| Comentário: só o autor, < 24 h (tempo do servidor); moderação por ADMIN+ | E-05 | `CORE/comment/CommentController.java` | `CommentAbacIT` |
| Membros: ADMIN só mexe em MEMBER/VIEWER; o tenant nunca fica sem OWNER (`FOR UPDATE` contra corrida) | E-01 | `AS/members/MembershipPolicies.java`, `MembershipService.java` | `MembershipPoliciesTest`, `MembersApiIT` (corrida verificada por mutação) |
| Todo handler em `/api` tem `@PreAuthorize` e está no catálogo; rota não mapeada → negada | E-01 | `CORE/security/SecurityConfig.java` (`denyAll`) | `EndpointAuthorizationIT` (8 chamadores × 27 endpoints) |
| Matriz do README **gerada a partir do código** | — | — | `AuthorizationMatrixDocTest`, `MemberMatrixDocTest` |

## Isolamento multi-tenant (ADR-0002)

| Controle | Ameaças | Código | Prova |
|---|---|---|---|
| Barreira 1: tenant só do `tid`, em escopo que sempre restaura o anterior | I-01, I-02 | `CORE/tenancy/TenantContext.java`, `TenantContextFilter.java` | `IsolationLayersIT.concurrentRequests…` |
| Barreira 2: filtro Hibernate `@TenantId` (inclusive em `findById`) | I-01 | entidades com `@TenantId`, `CORE/tenancy/TenancyConfig.java` | `IsolationLayersIT.hibernateFilterAlone…` |
| Barreira 3: RLS `FORCE` com `USING`/`WITH CHECK`; app sem BYPASSRLS nem ownership; `app.tenant_id` gravado a cada checkout do pool | I-01, I-03 | `MIG/V3__row_level_security.sql`, `CORE/tenancy/TenantAwareDataSource.java` | `IsolationLayersIT` (RLS sozinho, papel, toda tabela com política, pool) |
| FKs compostas `(id, tenant_id)` | I-01 | `MIG/V1__domain.sql` | — |
| `@Async` e consumidores: tenant vem de quem submete ou da mensagem | I-02 | `CORE/tenancy/TenancyConfig.java` (`TaskDecorator`), `CORE/activity/ProjectActivityConsumer.java` | `AsyncPropagationIT` |
| **Suíte de vazamento** sobre todo o `ApiCatalog`, com o header `X-Tenant-Id` da vítima | I-01 | — | **`TenantLeakIT`** (critério de aceite; mutações em `ADR-0002`) |
| 404 idêntico para "não existe" e "é de outro tenant" | I-04 | `CORE/web/NotFoundException.java` | `InputHardeningIT`, `TenantLeakIT` |

## Borda (gateway)

| Controle | Ameaças | Código | Prova |
|---|---|---|---|
| Remove do cliente `X-Tenant-Id`, `X-User-Id`, `X-Forwarded-*`, `Forwarded`, `X-Request-Id`; gera `X-Request-Id` | S-07, T-07 | `GW/HeaderSanitizer.java` | `GatewayIT.clientCannotForgeInfrastructureHeaders` |
| Rate limit por tenant e plano, Bucket4j + Redis (CAS), headers `RateLimit-Policy`/`RateLimit`/`Retry-After`; fallback local se o Redis cair | D-01, D-05 | `GW/RateLimiter.java`, `TenantRateLimitFilter.java` | **`MultiInstanceRateLimitIT`** (critério de aceite), `RateLimitIT`, `RedisOutageIT` |
| Limite por IP antes da autenticação | D-03 | `GW/IpRateLimitFilter.java` | — |
| API key `th_live_…` (Argon2id, escopos, revogação) trocada por JWT curto via grant próprio; a chave nunca vai ao downstream | S-05, E-03 | `AS/apikeys/*`, `GW/ApiKeyExchange.java` | `ApiKeysIT`, `GatewayIT` |
| CORS por allowlist, sem credenciais; CSP `default-src 'none'`; corpo ≤ 64 KB | I-10, D-02 | `GW/SecurityConfig.java`, `GW/RoutesConfig.java` | `GatewayIT` |

## Entrada, saída e dados

| Controle | Ameaças | Código | Prova |
|---|---|---|---|
| DTOs dedicados; campo desconhecido → 400 (mass assignment); Bean Validation; página ≤ 100; corpo ≤ 64 KB; sem `Content-Length` → 411 | T-01, D-02 | `application.yml` (Jackson), `CORE/web/PayloadLimitFilter.java` | `InputHardeningIT` |
| Erros como ProblemDetail, sem stack trace; actuator só `health`, numa porta interna | I-05, E-08 | `application.yml`, `compose.yaml` (`MANAGEMENT_SERVER_PORT`) | `InputHardeningIT`, ZAP |
| Anexos por URL pré-assinada (tipo e tamanho na assinatura; chave `<tenant>/<uuid>`; download como `attachment`) | T-05, I-09 | `CORE/attachment/AttachmentController.java` | `AttachmentStorageIT` |
| Logs em JSON (ECS): CR/LF escapados; tokens nunca logados | I-06 | `application.yml` (`logging.structured`) | SAST |

## Webhooks (I-07, S-06, D-06), auditoria (R-01..R-04, T-03) e LGPD

| Controle | Código | Prova |
|---|---|---|
| Outbox na transação do evento; HMAC-SHA256 com timestamp e id de entrega; segredo cifrado | `CORE/webhook/WebhookPublisher.java`, `WebhookDispatcher.java` | `WebhookIT` |
| SSRF: o `SsrfGuard` é o `DnsResolver` do cliente HTTP (conecta no IP validado); bloqueia loopback, privados, link-local/metadata, CGNAT, ULA, IPv4 mapeado; sem redirects | `CORE/webhook/SsrfGuard.java` | `SsrfGuardTest` (28 formas), `WebhookIT` (rebinding, redirect) |
| Despachante: único bypass de RLS é uma função `SECURITY DEFINER` que devolve só (id, tenant); entregas em paralelo, 4 conexões por destino, backoff com jitter, desativação após 3 falhas | `MIG/V5__webhooks_and_audit.sql`, `WebhookDispatcher.java` | `WebhookIT` |
| Auditoria de toda escrita e leitura sensível; append-only (grant + trigger, inclusive para superuser); cadeia de hash por tenant; IP e user agent fora da cadeia | `CORE/audit/*`, `MIG/V5__webhooks_and_audit.sql` | `AuditIT` (adulteração detectada na linha exata) |
| Exportação e eliminação do titular; anonimização preserva a cadeia; único OWNER não elimina a conta | `CORE/privacy/PrivacyController.java`, `AS/account/AccountController.java` | `PrivacyIT`, `AccountIT` ([lgpd.md](lgpd.md)) |

## Pipeline (E-07)

SAST, SCA, scan de imagem e DAST bloqueiam o merge com achado alto: ver [security-pipeline.md](security-pipeline.md).

---

# Como eu auditaria este sistema

Um roteiro para quem recebe o TenantHub para revisão e não quer confiar na palavra de quem o escreveu.

1. **Ler o modelo antes do código.** Comece por [threat-model.md](threat-model.md) (ativos, fronteiras, a lista STRIDE e os riscos residuais) e pelos [ADRs](adr/). A pergunta é se as decisões batem com as ameaças: cada risco "Alto" precisa ter um controle **e** um teste nesta página.
2. **Rodar a evidência, não só ler.** `./ci.sh` sobe tudo e executa testes, SAST, Trivy, smoke tests e ZAP. Confira os relatórios em `build/` contra o que [security-pipeline.md](security-pipeline.md) afirma.
3. **Testar os testes.** Um teste que nunca falha não prova nada. As mutações já documentadas (ADR-0002, ADR-0003, ADR-0005, security-pipeline.md) podem ser repetidas, e vale inventar outras, por exemplo:
   - tirar um `@PreAuthorize`: `EndpointAuthorizationIT` deve quebrar;
   - remover `FORCE ROW LEVEL SECURITY` de uma tabela: `IsolationLayersIT.everyTable…` deve quebrar;
   - comentar o `guard.check` **e** o `DnsResolver` do despachante: `WebhookIT.dnsRebinding…` deve quebrar.
4. **Atacar pela porta da frente, com dois tenants.** Com a stack de pé, use `infra/lib/oauth.sh` para obter tokens de `alice` (acme) e `carol` (globex) e tente, sempre pelo gateway (`:8000`):
   - ids do acme com o token do globex em todo endpoint;
   - `X-Tenant-Id` e `X-Forwarded-For` forjados;
   - JWT com `alg=none`, HS256 com a chave pública, `aud` trocado;
   - refresh token reapresentado depois de rotacionado;
   - webhook para `169.254.169.254`, `[::ffff:127.0.0.1]`, `2130706433` e um nome que resolva para 10.x;
   - estouro de cota do plano Free;
   - comentário alheio dentro e fora da janela de 24 h.
5. **Olhar o banco como DBA.** Como superuser:
   - `\dp` e `pg_policies` em todas as tabelas;
   - `rolbypassrls` dos papéis;
   - dono e `SECURITY DEFINER` de `claim_webhook_deliveries`;
   - `oauth2_authorization` e `api_keys` sem nenhum segredo em claro;
   - `users.mfa_secret_enc` cifrado.
6. **Configuração e segredos.** Procure valores padrão de dev no `compose.yaml` (KEKs, senhas): em produção eles precisam vir de um cofre. Confira os headers reais (`curl -D -`) de cada serviço e se o actuator não aparece nas portas publicadas.
7. **Logs e trilha.** Gere ações negadas e confira `GET /api/audit-events` (ator, motivo ABAC, `X-Request-Id`). Adultere uma linha como superuser e confirme que `GET /api/audit-events/verification` aponta exatamente essa linha. Confira também que nenhum log traz token, senha ou API key.
8. **Fechar contra um padrão externo:** o checklist abaixo.

## Checklist OWASP ASVS 4.0.3, nível 2

Legenda: ✅ atende · ⚠️ parcial · ❌ não atende · N/A não se aplica. Os itens ⚠️ e ❌ estão também nos riscos residuais (R-RES-*) do threat model. Os IDs seguem a numeração da versão 4.0.3, e o texto foi resumido.

### V1 Arquitetura

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 1.1.2 | Modelagem de ameaças a cada mudança relevante | ✅ | threat-model.md revisado em cada fase |
| 1.2.2 | Comunicação entre componentes autenticada | ✅ | JWT revalidado no core e no auth-server; gateway → auth-server com client secret |
| 1.4.1 | Controle de acesso aplicado em ponto confiável (servidor) | ✅ | `@PreAuthorize` + `AccessPolicies` no core; nunca só no gateway |
| 1.4.4 | Mecanismo único e testado de controle de acesso | ✅ | `libs/policy` (motor único), ADR-0003 |
| 1.4.5 | Controle de acesso por atributo, não só por papel | ✅ | ABAC de comentários, membros e LGPD |
| 1.5.3 | Validação de entrada na camada de serviço confiável | ✅ | Bean Validation e checagens no core/auth-server, não só no gateway |
| 1.6.2 | Gestão de chaves com proteção de material | ⚠️ | KEK por serviço via ambiente; sem KMS/HSM (R-RES-02) |
| 1.7.1 | Formato de log comum | ✅ | ECS (JSON) nos três serviços |
| 1.8.1 | Dados sensíveis identificados e classificados | ✅ | tabela de ativos do threat model |
| 1.9.1 | Comunicação entre componentes cifrada | ❌ | rede interna do compose em HTTP (R-RES-01) |

### V2 Autenticação

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 2.1.1 / 2.1.7 | Senha ≥ 12 caracteres; checagem contra senhas vazadas | N/A | não há cadastro nem troca de senha pelo usuário (Q4/Q7, R-RES-06) |
| 2.2.1 | Anti-automação contra força bruta e credential stuffing | ✅ | `LoginAttempts` + `LoginRateLimitFilter`; `LockoutIT` |
| 2.2.3 | Notificar o usuário após mudança de credencial/MFA | ❌ | sem canal de e-mail (Q7); eventos ficam em `security_events` |
| 2.4.1 | Senha com KDF aprovada e salt | ✅ | Argon2id |
| 2.5.6 | Recuperação segura (OTP/código de recuperação) | ✅ | códigos de recuperação de 80 bits, uso único, só hash |
| 2.7.x / 2.9.x | Out-of-band / verificadores criptográficos | N/A | não usados |
| 2.8.1 | OTP com tempo de vida definido | ✅ | TOTP de 30 s, janela ±1 |
| 2.8.3 | Algoritmo aprovado para OTP | ✅ | HMAC-SHA1 conforme RFC 6238/4226 |
| 2.8.4 | OTP usado no máximo uma vez | ✅ | `mfa_last_step`; `MfaFlowIT.theSameTotpCodeIsAcceptedOnlyOnce` |
| 2.8.5 | Reuso/falha de OTP registrado e recusado | ✅ | `MFA_FAILURE` + bloqueio |
| 2.10.1 / 2.10.4 | Segredos de serviço fora do código, em cofre | ⚠️ | fora do código (ambiente); o compose tem valores padrão de dev; sem cofre |

### V3 Sessão e tokens

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 3.1.1 | Token de sessão nunca na URL | ✅ | `access_token` na query é recusado (`JwtValidationIT`); o code é de uso único, 60 s |
| 3.2.1 | Novo token de sessão ao autenticar | ✅ | troca de id no login **e** no MFA |
| 3.3.1 | Logout/expiração invalidam a sessão | ⚠️ | refresh e família revogáveis; JWT vale até expirar (5 min, R-RES-03) |
| 3.4.1 | Cookie `Secure` | ⚠️ | `SESSION_COOKIE_SECURE=true` atrás de TLS; o compose local é HTTP |
| 3.4.2 / 3.4.3 | Cookie `HttpOnly` e `SameSite` | ✅ | `application.yml` do auth-server |
| 3.5.1 | Usuário pode revogar tokens OAuth | ✅ | `/oauth2/revoke` do SAS; eliminação de conta derruba todas as autorizações |
| 3.5.2 | Sem segredos estáticos como token de sessão de API | ✅ | API key trocada por JWT de 5 min (ADR-0004) |
| 3.5.3 | Tokens stateless assinados e validados | ✅ | RS256, `JwtValidationIT` |
| 3.7.1 | Reautenticação antes de ações sensíveis | ✅ | senha para mexer no MFA e eliminar a conta |

### V4 Controle de acesso

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 4.1.1 | Aplicado no servidor | ✅ | core e auth-server; gateway é camada extra |
| 4.1.2 | Atributos de autorização não manipuláveis pelo usuário | ✅ | tenant e papel só do token; mass assignment recusado |
| 4.1.3 | Menor privilégio | ✅ | matriz do README; integrações sem exclusão |
| 4.1.5 | Falha segura | ✅ | `denyAll` padrão; política com erro nega |
| 4.2.1 | Proteção contra IDOR | ✅ | `TenantLeakIT` em todos os endpoints |
| 4.2.2 | Proteção contra CSRF | ✅ | CSRF nos formulários do AS; API só com bearer |
| 4.3.1 | MFA em interfaces administrativas | ⚠️ | MFA disponível para todos, mas não obrigatório para OWNER/ADMIN |

### V5 Validação, sanitização e codificação

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 5.1.1 | Proteção contra poluição de parâmetros HTTP | ✅ | parâmetros de segurança exigem valor único (`ApiKeyGrant`, `PublicClientRefreshTokenAuthentication`) |
| 5.1.2 | Proteção contra mass assignment | ✅ | `FAIL_ON_UNKNOWN_PROPERTIES`; `InputHardeningIT` |
| 5.1.3 / 5.1.4 | Validação positiva; dados tipados | ✅ | Bean Validation, records, UUID, enums |
| 5.2.6 | Proteção contra SSRF | ✅ | `SsrfGuard`; `SsrfGuardTest`, `WebhookIT` |
| 5.3.4 | Consultas parametrizadas | ✅ | JPA/JdbcClient; FindSecBugs bloqueia concatenação (mutação comprovada) |
| 5.3.x | Codificação de saída por contexto | ✅ | `HtmlUtils.htmlEscape` na página MFA; APIs só JSON |
| 5.5.3 | Desserialização segura | ✅ | Jackson sem default typing; SAS com allowlist |

### V6 Criptografia

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 6.1.1 | Dados regulados cifrados em repouso | ⚠️ | segredos (TOTP, chaves JWT, webhooks) cifrados; banco e volumes dependem da infraestrutura |
| 6.2.1 / 6.2.5 | Falha segura; sem modos inseguros | ✅ | AES-256-GCM com AAD; `AeadTest` |
| 6.2.2 | Algoritmos aprovados | ✅ | AES-GCM, RS256, Argon2id, HMAC-SHA256, SHA-256 |
| 6.3.1 | CSPRNG | ✅ | `SecureRandom` (SAST bloqueia `Random`) |
| 6.4.1 | Solução de gestão de chaves | ❌ | KEK em variável de ambiente (R-RES-02); troca por KMS isolada em `Aead` |
| 6.4.2 | Material de chave não exposto | ✅ | JWKS só com chaves públicas; `KeyRotationIT` |

### V7 Erros e logs

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 7.1.1 | Sem credenciais ou tokens nos logs | ✅ | nenhum log de token; tokens só como hash no banco |
| 7.1.3 / 7.2.1 / 7.2.2 | Eventos de segurança, decisões de autenticação e de autorização registrados | ✅ | `security_events` (AS); `audit_events` com DENIED e motivo ABAC |
| 7.1.4 | Informação suficiente para investigação | ✅ | ator, tenant, ação, recurso, resultado, IP, UA, `X-Request-Id` |
| 7.3.1 | Codificação contra injeção em log | ✅ | ECS (JSON) |
| 7.3.3 | Logs de segurança protegidos contra adulteração | ✅ / ⚠️ | trilha de auditoria append-only com cadeia de hash; logs de stdout dependem do coletor |
| 7.4.1 | Mensagem de erro genérica | ✅ | ProblemDetail sem stack trace |

### V8 Proteção de dados

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 8.1.1 | Sem cache de dados sensíveis | ✅ | `Cache-Control: no-store` nas respostas da API |
| 8.2.2 | Nada sensível em armazenamento do browser | ✅ | SPA de demo guarda tokens só em memória |
| 8.3.1 | Dados sensíveis no corpo/header, não na URL | ✅ | API key em header; tokens em header; URL pré-assinada de 5 min |
| 8.3.2 | Usuário pode exportar e eliminar seus dados | ✅ | LGPD (`PrivacyIT`, `AccountIT`) |
| 8.3.4 | Dados sensíveis identificados com política | ✅ | ativos do threat model; lgpd.md |
| 8.3.8 | Retenção e descarte definidos | ⚠️ | histórico de refresh e chaves aposentadas expiram; dados de negócio sem política de retenção |

### V9 Comunicação

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 9.1.1 | TLS em toda conexão de cliente | ❌ | local em HTTP; produção pressupõe TLS no balanceador (R-RES-01) |
| 9.2.2 | Conexões internas cifradas | ❌ | idem |

### V10 Código malicioso e supply chain

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 10.3.2 | Componentes de fontes confiáveis, com integridade | ✅ | versões fixas; actions do CI por SHA; SCA e Trivy bloqueando |

### V11 Lógica de negócio

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 11.1.4 | Limites contra abuso automatizado | ✅ | rate limit por plano e por IP; `MultiInstanceRateLimitIT` |

### V12 Arquivos e recursos

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 12.1.1 | Limite de tamanho de arquivo | ✅ | 25 MB, tamanho dentro da assinatura |
| 12.3.1 | Nome de arquivo do usuário não vira caminho | ✅ | chave `<tenant>/<uuid>` gerada no servidor |
| 12.4.1 | Arquivos fora do servidor de aplicação | ✅ | object storage S3 privado |
| 12.5.1 / 12.5.2 | Tipos permitidos; download como `attachment` | ✅ | allowlist de content-type; `Content-Disposition` na URL de download |
| 12.6.1 | Allowlist para requisições do servidor | ✅ | `SsrfGuard` |

### V13 API

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 13.1.3 | URLs de API sem informação sensível | ✅ | nenhuma credencial na URL |
| 13.1.4 | Autorização por URI e por recurso | ✅ | `@PreAuthorize` + filtro de tenant + ABAC |
| 13.2.1 | Só métodos HTTP previstos | ✅ | `denyAll` para o não mapeado |
| 13.2.3 | CSRF em REST com cookie | N/A | API sem cookie |
| 13.2.5 | Content-Type validado | ✅ | 415 fora de JSON (visto pelo ZAP) |
| 13.2.6 | Integridade de mensagens | ✅ | webhooks com HMAC e timestamp |

### V14 Configuração

| ID | Requisito | Status | Evidência |
|---|---|---|---|
| 14.1.1 | Build e deploy automatizados e seguros | ✅ | CI com 4 portões |
| 14.2.1 | Componentes atualizados | ⚠️ | SCA/Trivy verdes; 3 CVEs do Spring 6.2 aceitas com expiração (R-RES-11) |
| 14.3.2 | Sem modo debug em produção | ✅ | sem stack trace; actuator restrito e fora da porta pública |
| 14.3.3 | Headers sem versão de componentes | ✅ | sem `Server` com versão; `server_tokens off` no demo |
| 14.4.3 | Content-Security-Policy | ✅ | AS, gateway e demo |
| 14.4.4 | `X-Content-Type-Options: nosniff` | ✅ | padrão do Spring Security |
| 14.4.5 | HSTS | ⚠️ | só com TLS (balanceador) |
| 14.4.6 | Referrer-Policy | ⚠️ | só na SPA de demo |
| 14.4.7 | Proteção contra framing | ✅ | `X-Frame-Options: DENY` + `frame-ancestors 'none'` |
| 14.5.3 | CORS por allowlist | ✅ | gateway e auth-server; `GatewayIT`, `AuthorizationCodeFlowIT` |
| 14.5.4 | Headers de infraestrutura confiáveis | ✅ | `HeaderSanitizer` |

**Resumo:** os ❌ concentram-se em transporte (TLS interno e externo, que é responsabilidade da infraestrutura de deploy) e em gestão de chaves (KMS). Os ⚠️ mais relevantes para a aplicação, numa próxima iteração:

1. tornar MFA obrigatório para OWNER e ADMIN (4.3.1);
2. notificar o usuário quando credenciais ou MFA mudam (2.2.3);
3. migrar para Spring Boot 4 (14.2.1).
