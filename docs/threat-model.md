# TenantHub — Modelo de ameaças (STRIDE)

- **Versão:** 1.0 (Fase 1)
- **Data:** 2026-11-12
- **Método:** STRIDE por elemento do DFD, com severidade = probabilidade × impacto (Alta / Média / Baixa)
- **Revisão:** a cada fase; cada ameaça aponta a fase que entrega a mitigação e o teste que a prova

Este documento é a fonte de verdade dos controles. `docs/security.md` (Fase 10) vai mapear cada mitigação daqui para a classe/arquivo que a implementa.

---

## 1. Escopo e premissas

**No escopo:** auth-server, gateway, core-service, PostgreSQL, Redis, MinIO, a entrega de webhooks de saída e o pipeline de CI.

**Fora do escopo:** o frontend SPA em si (só o cliente OAuth dele é modelado), infraestrutura de nuvem (WAF, KMS, rede do provedor), segurança física, e e-mail transacional.

**Premissas** (se alguma for falsa, a análise muda):

| # | Premissa |
|---|---|
| P1 | Todo tráfego externo usa TLS. No `docker compose` local é HTTP; isso é aceito só no ambiente de dev (ver R-RES-01). |
| P2 | Só o **gateway**, o **auth-server** e o endpoint S3 (acessível só com URL pré-assinada) ficam expostos fora da rede do compose. core-service, Postgres e Redis ficam apenas na rede interna. |
| P3 | Um usuário pode pertencer a vários tenants, mas cada access token vale para **um** tenant (claim `tid`). |
| P4 | Segredos (chave de assinatura, chave de cifra do TOTP, senhas de banco) vêm de variáveis/arquivos montados, nunca do repositório. |
| P5 | O tempo de referência para regras de negócio (ABAC 24h, expirações) é o relógio do servidor, nunca um valor enviado pelo cliente. |

---

## 2. Arquitetura e fluxo de dados (DFD)

```mermaid
flowchart LR
  subgraph INTERNET["Zona não confiável (Internet)"]
    SPA["SPA (browser)<br/>cliente público + PKCE"]
    INT["Integração M2M<br/>client_credentials ou API key"]
    HOOK["Endpoint de webhook<br/>do cliente"]
    ATK(("Atacante"))
  end

  subgraph DMZ["Zona de borda"]
    AS["auth-server<br/>Spring Authorization Server"]
    GW["gateway<br/>Spring Cloud Gateway<br/>rate limit, API keys"]
  end

  subgraph INTERNAL["Zona interna (rede do compose)"]
    CORE["core-service<br/>resource server"]
    PGA[("Postgres<br/>authdb")]
    PGC[("Postgres<br/>coredb + RLS")]
    REDIS[("Redis<br/>buckets, sessões,<br/>cache de API key")]
    S3[("S3 (SeaweedFS)<br/>anexos")]
    OTEL["OTel Collector"]
  end

  SPA -- "1 /oauth2/authorize, /token" --> AS
  INT -- "2 /oauth2/token (client_credentials)" --> AS
  SPA -- "3 API + Bearer JWT" --> GW
  INT -- "4 API + Bearer JWT ou X-API-Key" --> GW
  GW -- "5 JWKS" --> AS
  GW -- "6 buckets / API key" --> REDIS
  GW -- "7 rota interna" --> CORE
  CORE -- "8 JWKS" --> AS
  AS --> PGA
  AS -- "sessões de login" --> REDIS
  CORE -- "SET LOCAL app.tenant_id" --> PGC
  CORE -- "presigned URLs" --> S3
  SPA -. "9 upload/download presigned" .-> S3
  CORE -- "10 webhook HMAC" --> HOOK
  AS & GW & CORE -.-> OTEL
```

### Fronteiras de confiança

| ID | Fronteira | O que cruza | Por que importa |
|---|---|---|---|
| TB1 | Internet → auth-server | credenciais, códigos, tokens | ponto de ataque a identidade |
| TB2 | Internet → gateway | toda chamada de API | único ponto de entrada da API; rate limit e remoção de headers internos |
| TB3 | gateway → core-service | requisição já filtrada | core **não** confia no gateway: revalida o JWT (defesa em profundidade) |
| TB4 | core-service → Postgres | queries com contexto de tenant | RLS é a última barreira contra vazamento entre tenants |
| TB5 | core-service → Internet (webhooks) | requisições de saída para URL escolhida pelo cliente | vetor de SSRF |
| TB6 | browser → object storage S3 | arquivos | bytes de terceiros entram sem passar pela aplicação |
| TB7 | Fronteira entre tenants (lógica) | — | atravessa todas as zonas; é o risco nº 1 do produto |

---

## 3. Ativos

| ID | Ativo | Classificação | Onde vive |
|---|---|---|---|
| A1 | Dados de projeto/tarefa/comentário/anexo de cada tenant | Confidencial (dados de cliente) | coredb, object storage S3 |
| A2 | Credenciais de usuário (hash de senha, segredo TOTP, códigos de recuperação) | Restrito | authdb |
| A3 | Chave privada de assinatura de JWT | Restrito (comprometimento = comprometimento total) | authdb, tabela `signing_keys`, cifrada com AES-256-GCM sob a KEK `TENANTHUB_KEK` |
| A4 | Refresh tokens, códigos de autorização | Restrito | authdb, só como `h1:` + SHA-256 (`HashingAuthorizationService`) |
| A5 | API keys e segredos de cliente OAuth | Restrito | authdb / coredb (só hash) |
| A6 | Segredos de assinatura de webhook | Restrito | coredb (cifrado) |
| A7 | Log de auditoria | Integridade crítica | coredb (append-only) |
| A8 | Dados pessoais (nome, e-mail, IP, user agent) | Pessoal — LGPD | authdb, coredb, logs, telemetria |
| A9 | Disponibilidade do serviço por tenant | Contratual (plano) | — |

## 4. Atores de ameaça

| Ator | Capacidade | Objetivo típico |
|---|---|---|
| Anônimo na Internet | scripts, listas de credenciais vazadas, scanners | tomada de conta, DoS, SSRF |
| Usuário legítimo de outro tenant | conta válida, token válido do próprio tenant | **ler/alterar dados de outro tenant** |
| Usuário de baixo privilégio no mesmo tenant (VIEWER/MEMBER) | token válido | escalar papel, editar o que não é seu |
| Integração comprometida | API key ou client secret vazado | exfiltração em massa |
| Insider com acesso ao banco | SQL direto | apagar rastros na auditoria |
| Supply chain | dependência ou imagem base vulnerável | RCE |

---

## 5. Análise STRIDE

Legenda da coluna **Fase**: número da fase que entrega a mitigação. **Prova**: o teste ou verificação que demonstra o controle.

### 5.1 Spoofing (falsificação de identidade)

| ID | Ameaça | Elemento | Sev. | Mitigação | Fase | Prova |
|---|---|---|---|---|---|---|
| S-01 | Credential stuffing / força bruta no login | auth-server | Alta | Senhas com Argon2id; bloqueio progressivo por conta (5 falhas → 1 min, dobrando até 30 min, nunca permanente; falhas de senha e de MFA no mesmo contador); rate limit por IP em `POST /login` e `/mfa` (10/min, antes do Argon2); MFA TOTP | 6 | `LockoutIT` (backoff, mensagem genérica, 429 por IP) |
| S-02 | Interceptação do authorization code (app maliciosa, logs, Referer) | fluxo 1 | Alta | PKCE **S256 obrigatório** para clientes públicos (plain rejeitado); `redirect_uri` com match exato; `state`; código de uso único com TTL ≤ 60 s | 2 | teste: troca sem `code_verifier` falha; segundo uso do código falha e revoga tokens emitidos com ele |
| S-03 | JWT forjado: `alg=none`, troca RS256→HS256 usando a chave pública como segredo, `kid`/`jku` apontando para chave do atacante | GW, CORE | Alta | Aceitar somente RS256; JWKS buscado da URL fixa do issuer configurado (nunca de `jku`/`x5u` do header); validar `iss`, `aud`, `exp`, `nbf`, `tid` | 3 | testes com tokens `alg=none`, HS256, assinatura de outra chave, `aud` errado, expirado → 401 |
| S-04 | Roubo e uso de refresh token | fluxo 1 | Alta | Rotação a cada uso; **reuso de token já consumido revoga a família inteira** (`RefreshTokenReuseDetector`: histórico de hashes consumidos; a PK serve de compare-and-set, então o uso paralelo também é detectado); evento `TOKEN_REUSE_DETECTED`; token vinculado ao `client_id`; tokens guardados só como hash | 6 | `RefreshTokenReuseIT` (critério de aceite, outras famílias intactas, uso concorrente); `TokenStorageIT` |
| S-05 | API key vazada (commit público, log) | fluxo 4 | Alta | Formato `th_live_<id>_<segredo>` com prefixo identificável (permite secret scanning); só o hash Argon2id é armazenado; escopos mínimos; revogação (vale em até 60 s, o TTL do cache do gateway); `last_used_at`; expiração opcional; validada só no auth-server, por um grant próprio que só o gateway usa (ADR-0004) | 7 | `ApiKeysIT`, `GatewayIT` (exchange em cache, chave nunca repassada ao downstream) |
| S-06 | Terceiro forja webhook para o endpoint do cliente; replay de webhook antigo | TB5 | Média | Assinatura `HMAC-SHA256(segredo, timestamp + "." + corpo)` no header; timestamp no header com tolerância documentada (5 min); id de entrega único para dedupe; segredo `whsec_…` por endpoint, cifrado em repouso ([webhooks.md](webhooks.md)) | 8 | `WebhookIT.deliversSignedEventsThatTheReceiverCanVerify` |
| S-07 | Cliente envia `X-Tenant-Id`, `X-User-Id` ou `X-Forwarded-*` forjados | TB2/TB3 | Alta | Gateway remove todos os headers internos recebidos de fora; core-service **ignora** headers de identidade e deriva tenant/usuário só do JWT validado; core não exposto fora da rede interna | 3, 7 | teste: requisição com `X-Tenant-Id` de outro tenant continua restrita ao `tid` do token |
| S-08 | Segredo de cliente M2M vazado | fluxo 2 | Média | Segredo armazenado com hash; escopos restritos por cliente; cliente vinculado a um tenant; rotação de segredo sem downtime (dois segredos ativos) | 2 | teste de client_credentials com segredo errado / escopo não concedido |
| S-09 | Comprometimento da chave de assinatura | A3 | Alta (impacto) | Chave gerada pelo próprio serviço e guardada cifrada (AES-256-GCM, AAD = kid) sob uma KEK que vem do ambiente; rotação via JWKS com período de sobreposição (chave nova assina, antiga só verifica até expirar o último token); `kid` em todo token; procedimento de rotação de emergência documentado | 2 | teste: token assinado pela chave antiga continua válido durante a sobreposição e falha após a remoção |
| S-10 | Bypass ou força bruta de MFA | auth-server | Alta | TOTP RFC 6238 (30 s, 6 dígitos, janela ±1) com segredo cifrado (AES-GCM, KEK); cada time-step vale uma vez (`mfa_last_step`); 3 erros derrubam a sessão parcial e todos contam no bloqueio da conta; 10 códigos de recuperação de 80 bits, só hash, uso único; sessão parcial (`MfaPendingAuthentication`, anônima para `authenticated()`) não alcança `/oauth2/authorize`; cadastrar ou remover o MFA exige senha (e código para remover) | 6 | `TotpTest` (vetores RFC 6238), `MfaFlowIT` (replay, recuperação, bloqueio, sessão parcial) |
| S-11 | Session fixation / CSRF no formulário de login e consentimento | auth-server | Média | Novo ID de sessão após autenticação; token CSRF nos formulários; cookies `HttpOnly`, `Secure`, `SameSite=Lax` | 2 | teste: ID de sessão muda após login; POST de login sem CSRF → 403 |

### 5.2 Tampering (adulteração)

| ID | Ameaça | Elemento | Sev. | Mitigação | Fase | Prova |
|---|---|---|---|---|---|---|
| T-01 | Mass assignment: enviar `tenantId`, `authorId`, `role`, `createdAt` no corpo | CORE | Alta | DTOs de entrada dedicados (records) sem campos controlados pelo servidor; Jackson com `FAIL_ON_UNKNOWN_PROPERTIES`; entidades nunca desserializadas direto | 3+ | teste: campo extra → 400; `tenantId` no corpo não muda o tenant gravado |
| T-02 | SQL injection | CORE, AS | Alta | Somente queries parametrizadas (JPA/JDBC); FindSecBugs no CI | 3, 9 | SAST sem achados `SQL_INJECTION` |
| T-03 | Adulteração ou remoção de registros de auditoria (inclusive por insider com SQL) | A7 | Alta | Role da aplicação só com `INSERT`/`SELECT` na tabela; trigger que rejeita `UPDATE`/`DELETE`/`TRUNCATE`, inclusive do superuser; **cadeia de hash por tenant** (`SHA-256(prev ‖ campos)`, serializada por advisory lock) e `GET /api/audit-events/verification` | 8 | `AuditIT`: a app recebe permission denied; o superuser recebe append-only; desligar o trigger e reescrever uma linha é detectado exatamente nela; 20 escritas concorrentes mantêm a cadeia válida |
| T-04 | Alteração de claims do token | GW, CORE | Alta | Coberto por S-03 (assinatura verificada em ambos) | 3 | — |
| T-05 | Upload malicioso: tipo falso, arquivo enorme, sobrescrever objeto de outro tenant | TB6 | Média | URL pré-assinada de PUT com `Content-Length` e `Content-Type` dentro da assinatura; tipos em allowlist e no máximo 25 MB; chave do objeto gerada pelo servidor (`<tenant>/<uuid>`); bucket privado; download com `Content-Disposition: attachment` | 4 | `AttachmentStorageIT`: tipo ou tamanho diferente do assinado → 403 do storage; acesso sem assinatura → 403; `TenantLeakIT`: presign de anexo de outro tenant → 404 |
| T-06 | Corpo de webhook alterado em trânsito | TB5 | Média | HMAC cobre o corpo; somente `https://` para destinos (exceto perfil de dev) | 8 | — |
| T-07 | Contornar rate limit manipulando `X-Forwarded-For` | GW | Média | Chave do bucket para chamadas autenticadas = tenant (do token ou da API key), nunca IP; para anônimas, IP vindo só de proxy confiável configurado | 7 | teste: variar `X-Forwarded-For` não renova o bucket |

### 5.3 Repudiation (repúdio)

| ID | Ameaça | Elemento | Sev. | Mitigação | Fase | Prova |
|---|---|---|---|---|---|---|
| R-01 | Usuário nega ter feito uma ação | CORE | Média | `AuditFilter`: toda escrita e leitura sensível em /api gera um evento com ator, ação (método + rota), recurso, resultado, motivo da negação ABAC, horário do servidor, `X-Request-Id`, além de IP e user agent fora da cadeia; consultável pelo ADMIN/OWNER (`GET /api/audit-events`) | 8 | `AuditIT.everyWriteAndSensitiveReadIsAuditedExactlyOnce` (parametrizado sobre o `ApiCatalog`) |
| R-02 | Ação feita por integração sem ator humano identificável | CORE | Média | Ator registrado como `api_key:<id>` ou `client:<client_id>`; nunca anônimo | 8 | idem |
| R-03 | Eventos de identidade não registrados (login, falha, MFA, reuso de token, mudança de papel, revogação de chave) | AS, CORE | Média | `security_events` no auth-server (login, bloqueio, MFA, reuso, exportação/eliminação de conta); ações de API, inclusive membros e chaves pelo gateway, na trilha do core (R-RES-10) | 6, 8 | `RefreshTokenReuseIT`, `LockoutIT`, `AccountIT` |
| R-04 | Exclusão LGPD apagar a trilha de auditoria | CORE | Média | Eventos referenciam só o UUID do ator; nome, e-mail, IP e user agent ficam numa tabela à parte, fora da cadeia de hash. Anonimizar apaga essa linha e a cadeia continua válida; a própria exclusão é auditada | 8 | teste: após exclusão, eventos continuam existindo sem PII |

### 5.4 Information disclosure (vazamento de informação)

| ID | Ameaça | Elemento | Sev. | Mitigação | Fase | Prova |
|---|---|---|---|---|---|---|
| **I-01** | **Usuário do tenant A lê/altera dados do tenant B** (IDOR entre tenants, filtro esquecido numa query nova, join que escapa do filtro) | CORE, TB7 | **Alta** | Três camadas: (1) tenant vem só do `tid` do JWT; (2) filtro Hibernate `tenant_id = :tid` ativado em toda sessão; (3) **RLS no Postgres** com `FORCE ROW LEVEL SECURITY` lendo `current_setting('app.tenant_id')`. Recurso de outro tenant responde **404** (não 403) | 4 | **suíte de vazamento**: para cada endpoint, token do tenant A tenta IDs do tenant B → nunca 2xx, nunca dado de B no corpo; teste que desliga o filtro Hibernate e prova que o RLS sozinho barra |
| I-02 | Contexto de tenant vaza entre requisições (ThreadLocal não limpo em thread de pool, `@Async`, consumidores, conexões reaproveitadas) | CORE | Alta | Contexto limpo em `finally`; `TaskDecorator` que copia e limpa o contexto em `@Async`; consumidores definem o tenant a partir da mensagem; `app.tenant_id` gravado em todo checkout do pool e zerado na devolução, nunca herdado (ver ADR-0002); sem tenant definido o RLS não retorna nada | 4 | teste concorrente alternando tenants no mesmo pool; teste de `@Async` e de consumidor |
| I-03 | Bypass de RLS porque a aplicação conecta como dono da tabela, superuser ou role com `BYPASSRLS` | TB4 | Alta | Dois roles: `tenanthub_migrator` (dono, usado só pelo Flyway) e `tenanthub_app` (sem `BYPASSRLS`, sem ownership); `FORCE ROW LEVEL SECURITY` mesmo assim | 4 | teste que verifica `rolbypassrls = false` e que query sem `app.tenant_id` retorna 0 linhas |
| I-04 | Enumeração de recursos e tenants | CORE | Média | IDs UUID (não sequenciais); 404 uniforme para "não existe" e "é de outro tenant" | 3, 4 | coberto pela suíte de vazamento |
| I-05 | Stack traces, versões e detalhes internos em erros | todos | Média | `ProblemDetail` (RFC 9457) genérico; sem `server.error.include-stacktrace`; header `Server` removido | 3 | teste de erro 500 sem stack trace no corpo; ZAP |
| I-06 | Segredos em logs e telemetria (Authorization, API key, TOTP, refresh token, PII em atributos de span) | todos | Alta | Nunca logar headers de autenticação nem corpos de `/oauth2/token`; mascaramento por padrão; segredo TOTP cifrado em repouso (AES-GCM, chave externa); atributos de span sem PII | 2, 6, 9 | teste que captura logs de um fluxo completo e procura por tokens/segredos |
| **I-07** | **SSRF via URL de webhook** (`http://169.254.169.254/`, `localhost`, `redis:6379`, IPv6 `::1`, IPs decimais/octais, DNS rebinding, redirect para IP interno) | TB5 | **Alta** | Somente `https`; resolver DNS e rejeitar loopback, privados (RFC 1918), link-local, CGNAT, multicast, ULA IPv6 e IPv4-mapeado; **conectar no IP já validado** (sem nova resolução, evita rebinding); não seguir redirects; timeouts curtos; tamanho máximo da resposta lida; validação no cadastro **e** a cada entrega (`SsrfGuard` é o `DnsResolver` do cliente HTTP) | 8 | `SsrfGuardTest` (28 formas de endereço interno); `WebhookIT` (rebinding, redirect não seguido, cadastro recusado) |
| I-08 | Exportação LGPD inclui dados de outros titulares ou de outro tenant | CORE | Média | Exportação só do próprio usuário (ou pelo OWNER para membros do seu tenant); conteúdo limitado ao que o titular criou e seus dados cadastrais | 8 | teste: exportação não contém e-mail/nome de outros usuários |
| I-09 | Anexo acessado por URL adivinhada ou compartilhada | TB6 | Média | Bucket privado; GET presigned de curta duração (≤ 5 min) emitido só após autorização | 4 | teste: URL expirada → 403 do MinIO |
| I-10 | CORS permissivo permite que site terceiro leia respostas | GW | Média | Allowlist explícita de origens no gateway; sem `*` com credenciais; métodos e headers restritos. O core-service não responde CORS (não é acessível pelo browser) | 7 | teste: origem não listada não recebe `Access-Control-Allow-Origin` |
| I-11 | Enumeração de usuários no login (mensagem ou tempo diferentes para e-mail inexistente) | AS | Baixa | Mensagem única; verificação de hash executada mesmo para usuário inexistente (hash fictício) | 6 | teste de mensagem igual |
| I-12 | Timing attack em comparação de HMAC, segredos e códigos | todos | Baixa | `MessageDigest.isEqual` / verificação do Argon2 (tempo constante) | 6, 7, 8 | revisão + SAST |

### 5.5 Denial of service (negação de serviço)

| ID | Ameaça | Elemento | Sev. | Mitigação | Fase | Prova |
|---|---|---|---|---|---|---|
| D-01 | Tenant ruidoso esgota capacidade compartilhada | GW | Alta | Rate limit distribuído (Bucket4j + Redis, CAS) por tenant e por plano; headers `RateLimit-Policy`/`RateLimit`/`Retry-After` (ADR-0005) | 7 | **`MultiInstanceRateLimitIT`**: 3 instâncias, 60 requests concorrentes de um tenant FREE de 5/min → exatamente 5 passam |
| D-02 | Payloads grandes, JSON profundo, páginas gigantes | GW, CORE | Média | Limite de corpo no gateway e no servidor; `StreamReadConstraints` do Jackson (profundidade, tamanho de string); `size` de paginação com teto | 3, 7 | teste: corpo acima do limite → 413; `size=100000` limitado |
| D-03 | Argon2 usado como amplificador de CPU (enxurrada de logins ou API keys inválidas) | AS, GW | Média | Rate limit **antes** da verificação do hash; cache curto do resultado da verificação de API key (pelo id, nunca pelo segredo em claro); parâmetros do Argon2 calibrados e documentados | 6, 7 | teste de carga com API keys inválidas não derruba o gateway |
| D-04 | Atacante bloqueia a conta da vítima de propósito | AS | Média | Bloqueio temporário com backoff (não permanente); contagem por conta **e** por IP; login com MFA de origem já conhecida não é bloqueado pelo contador de IP de terceiros | 6 | teste do backoff |
| D-05 | Redis indisponível | GW | Média | Fail-open com limite local por instância após 200 ms, com log `WARN` (Q2) | 7 | `RedisOutageIT` |
| D-06 | Endpoints de webhook lentos ou fora do ar esgotam os workers | CORE | Média | Outbox no banco (mesma transação do evento); despachante em paralelo (virtual threads) com no máximo 4 conexões por destino; timeouts de 3 s/5 s; o corpo da resposta não é lido; retry exponencial com jitter (8 tentativas); endpoint desativado após 3 entregas `FAILED` seguidas | 8 | `WebhookIT` (retry, desativação) |
| D-07 | ReDoS em validação | CORE | Baixa | Evitar regex com backtracking catastrófico; preferir validadores prontos do Bean Validation | 3 | SAST |

### 5.6 Elevation of privilege (elevação de privilégio)

| ID | Ameaça | Elemento | Sev. | Mitigação | Fase | Prova |
|---|---|---|---|---|---|---|
| E-01 | MEMBER/VIEWER altera o próprio papel ou o de outro; ADMIN se promove a OWNER; tenant fica sem OWNER | AS (API de membros), CORE | Alta | Matriz RBAC central: só OWNER concede OWNER/ADMIN; ADMIN gerencia MEMBER/VIEWER; impedir remoção/rebaixamento do último OWNER; o papel vem só da claim `roles`, que o auth-server emite a partir do banco para o par (usuário, `tid`), nunca de input | 5 | `RolePermissionsTest`, `MembershipPoliciesTest` (tabelas); `MembersApiIT`, incluindo a corrida entre dois OWNERs; matriz do README gerada e validada por teste (ADR-0003) |
| E-02 | Token emitido para o tenant A usado no tenant B (usuário membro de ambos ou não) | CORE | Alta | `tid` obrigatório no token; papel resolvido para o par (usuário, `tid`); trocar de tenant exige novo token (ver Q1) | 3, 4 | suíte de vazamento inclui usuário membro dos dois tenants |
| E-03 | API key ou cliente M2M excede seus escopos | GW, CORE | Alta | Escopos verificados por endpoint; API keys nunca recebem escopos administrativos (membros, papéis, chaves, webhooks, LGPD) | 7 | teste por escopo |
| E-04 | Confused deputy: core confia que o gateway já autorizou | TB3 | Alta | core-service é resource server completo: revalida JWT e aplica RBAC/ABAC sozinho | 3 | teste chamando o core direto (sem gateway) com token inválido → 401 |
| E-05 | Burlar regra ABAC temporal (editar comentário após 24h) mandando data no request ou explorando fuso | CORE | Média | Políticas recebem `Clock` injetado; tempo é do servidor, em UTC; `createdAt` gravado pelo servidor | 5 | testes com relógio fixo em 23h59 e 24h01 |
| E-06 | Abuso do fluxo de anonimização/exportação LGPD para agir sobre outro usuário | CORE | Alta | Somente o próprio titular ou OWNER do tenant; exclusão exige reautenticação recente (`auth_time` ≤ 5 min) | 8 | teste de autorização dos endpoints LGPD |
| E-07 | Dependência ou imagem base com CVE crítica permite RCE | supply chain | Alta | Dependency-Check (CVSS ≥ 7) e Trivy (HIGH/CRITICAL corrigível) bloqueando o merge; imagem final Alpine com suporte, `apk upgrade` e usuário não-root (1001); JRE mínima via jlink; versões fixadas, incluindo actions do CI por SHA ([security-pipeline.md](security-pipeline.md)) | 9 | mutação com commons-text 1.9 (CVE-2022-42889) falha o Trivy |
| E-08 | Console administrativo/actuator exposto | AS, CORE, GW | Média | Actuator só `health`, numa porta de gerenciamento que não é publicada (`MANAGEMENT_SERVER_PORT`); nada de `env`, `heapdump` | 3, 9 | ZAP + teste de rota |

---

## 6. Riscos principais (ordem de prioridade)

1. **I-01 Vazamento entre tenants.** Impacto máximo para um SaaS B2B e o tipo de bug que aparece numa query nova escrita meses depois. Por isso são três camadas independentes e uma suíte que roda contra **todos** os endpoints, descobertos por reflexão (um endpoint novo sem cobertura faz o teste falhar).
2. **S-03 / S-09 Falsificação de token e chave de assinatura.** Quebra toda a autenticação de uma vez.
3. **S-04 Roubo de refresh token.** Tokens de longa duração no browser. A detecção de reuso transforma o roubo em evento visível e revogável.
4. **I-07 SSRF via webhooks.** A aplicação faz requisições para uma URL escolhida pelo cliente, de dentro da rede interna, onde Redis e Postgres estão.
5. **E-01 / E-02 Escalada de papel.** RBAC errado numa regra de membership dá controle do tenant.

## 7. Riscos residuais aceitos

| ID | Risco | Motivo da aceitação |
|---|---|---|
| R-RES-01 | HTTP sem TLS no ambiente `docker compose` | ambiente local de portfólio; produção pressupõe TLS terminado no balanceador (P1). O ZAP vai apontar isso e o achado será marcado como aceito com justificativa. |
| R-RES-02 | Chave de assinatura cifrada no banco sob uma KEK de variável de ambiente, não em HSM/KMS | sem nuvem no escopo; trocar a KEK por envelope encryption num KMS muda só a classe `Aead`. |
| R-RES-03 | Access token JWT não pode ser revogado antes de expirar | TTL curto (5 min); revogação de família corta o refresh. Introspecção a cada request foi descartada por custo. |
| R-RES-04 | DBA com superuser consegue apagar a tabela de auditoria inteira | a cadeia de hash detecta alteração, não impede destruição; exportação externa (WORM) ficaria para produção. |
| R-RES-05 | Arquivos enviados não passam por antivírus, e o storage não envia `X-Content-Type-Options` | fora do foco; o download forçado como `attachment` e a allowlist de tipos reduzem o impacto. |
| R-RES-07 | Mudança ou remoção de papel leva até 5 min para valer em tokens já emitidos | o papel viaja no access token (TTL de 5 min). O refresh já confere o pertencimento de novo; consultar o auth-server a cada request foi descartado pelo acoplamento. |
| R-RES-08 | `POST /api/members` responde 422 para e-mail sem conta: um ADMIN consegue descobrir se um e-mail existe no sistema | só ADMIN/OWNER autenticado de algum tenant pode perguntar; o fluxo de convite por e-mail (fora de escopo, Q7) resolveria. |
| R-RES-09 | Eliminação LGPD de conteúdo é por tenant: titular em vários tenants precisa de um pedido em cada | ver [lgpd.md](lgpd.md); orquestração por evento ficaria para uma fila entre auth-server e core |
| R-RES-10 | Eventos de login e MFA ficam em `security_events` do auth-server, separados da trilha por tenant do core (sem cadeia de hash) | login não pertence a um tenant; unificar exigiria um coletor central de auditoria |
| R-RES-11 | Spring Boot 3.5 / Spring Framework 6.2 sem correções OSS; 3 CVEs aceitas com expiração (não aplicáveis ao uso atual) | a stack exige Boot 3.x; ver [security-pipeline.md](security-pipeline.md#risco-aceito-spring-framework-62--spring-boot-35). Migração recomendada para Boot 4 |
| R-RES-06 | Sem recuperação de senha self-service | fora do escopo (Q7); reset é feito pelo OWNER/ADMIN e auditado. |

## 8. Rastreabilidade: requisito → ameaças

| Requisito do projeto | Ameaças cobertas |
|---|---|
| Authorization Server com JWT RS256 + JWKS rotativo | S-03, S-09, T-04 |
| Authorization Code + PKCE | S-02, S-11 |
| Client Credentials | S-08, E-03 |
| Refresh token rotativo com detecção de reuso | S-04, R-03 |
| MFA TOTP + códigos de recuperação | S-01, S-10 |
| Bloqueio por tentativas | S-01, D-04, I-11 |
| RBAC por tenant + ABAC | E-01, E-02, E-05 |
| Coluna `tenant_id` + RLS + filtro Hibernate + propagação de contexto | I-01, I-02, I-03, I-04, E-02 |
| Suíte de vazamento entre tenants | I-01, I-04, E-02 |
| Rate limit por plano | D-01, D-03, T-07 |
| API keys com hash Argon2 e escopos | S-05, E-03, D-03 |
| Webhooks HMAC + SSRF + retry | S-06, T-06, I-07, D-06 |
| Auditoria imutável | R-01..R-04, T-03 |
| LGPD (exportação, anonimização) | I-08, E-06, R-04 |
| Headers de segurança, CORS, mass assignment, Bean Validation, limites de payload | I-05, I-10, T-01, D-02, D-07 |
| SAST, SCA, Trivy, ZAP no CI | T-02, E-07, E-08, I-05 |

## 9. Decisões (fechadas em 2026-11-12)

| # | Questão | Decisão | Ameaças afetadas |
|---|---|---|---|
| Q1 | Usuário em vários tenants | Um token por tenant ativo (claim `tid`); trocar de tenant exige novo token | E-02, I-01 |
| Q2 | Redis fora do ar no gateway | Fail-open com limite local por instância (Bucket4j in-memory) + métrica/alerta | D-01, D-05 |
| Q3 | Onde validar API key | No gateway (lookup pelo prefixo, Argon2 com cache curto); o gateway repassa ao core um JWT interno de curta duração, então o core só conhece JWT | S-05, S-07, E-04 |
| Q4 | Criação de tenant | Seed (Flyway/seeder) + endpoint administrativo; sem cadastro self-service | S-01, D-01 |
| Q5 | Frontend | Sem SPA; PKCE demonstrado por testes e por uma página HTML estática mínima | S-02, I-10 |
| Q6 | CI | GitHub Actions como pipeline oficial, espelhado por um `ci.sh` local; o bloqueio de merge passa a valer quando o repositório for publicado com branch protection | E-07 |
| Q7 | Recuperação de senha por e-mail | Fora do escopo (residual R-RES-06) | S-01, I-11 |
