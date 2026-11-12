# Fluxos OAuth2 / OIDC do auth-server

Diagramas de cada fluxo implementado. Os IDs entre parênteses são ameaças de [threat-model.md](threat-model.md).
Para reproduzir os fluxos contra o compose: `infra/smoke-auth.sh`, ou no browser pela SPA de demonstração em <http://127.0.0.1:5173> (`demo/`).

Toda autorização é guardada com os valores de token só como `h1:` + SHA-256 (`HashingAuthorizationService`).

| Cliente | Tipo | Grants | Autenticação | TTLs |
|---|---|---|---|---|
| `tenanthub-spa` | público | `authorization_code` (PKCE S256 obrigatório), `refresh_token` | `none` | code 60 s, access 5 min, refresh 8 h (rotativo) |
| `acme-integration` | confidencial, vinculado ao tenant `acme` | `client_credentials` | `client_secret_basic` (hash Argon2id) | access 5 min, sem refresh |

Claims do access token: `iss` (fixo por configuração), `aud=tenanthub-api`, `sub` (UUID do usuário ou `client_id`), `tid`, `plan`, `roles` (só usuário), `scope`, `exp`/`iat`/`nbf`/`jti`. Header: `alg=RS256`, `kid`.

## 1. Authorization Code + PKCE (SPA)

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (SPA)
  participant AS as auth-server
  participant DB as authdb

  B->>B: code_verifier aleatório (32 bytes)<br/>code_challenge = BASE64URL(SHA-256(verifier))
  B->>AS: GET /oauth2/authorize?response_type=code&client_id=tenanthub-spa<br/>&redirect_uri&scope=openid profile&state&tenant=acme<br/>&code_challenge&code_challenge_method=S256
  AS->>AS: redirect_uri com match exato (senão 400, sem redirect)<br/>sem challenge ou method=plain → error=invalid_request (S-02)
  AS-->>B: 302 /login (sem sessão)
  B->>AS: POST /login (username, password, _csrf)
  AS->>DB: users (hash Argon2id)
  AS->>AS: novo id de sessão (S-11)
  AS-->>B: 302 de volta ao /oauth2/authorize
  AS->>DB: grava autorização + code (uso único, 60 s)
  AS-->>B: 302 redirect_uri?code&state
  B->>AS: POST /oauth2/token grant_type=authorization_code<br/>code, redirect_uri, client_id, code_verifier
  AS->>AS: SHA-256(verifier) == challenge?
  AS->>DB: membership(usuário, tenant=acme)<br/>(não membro ou tenant inexistente → invalid_grant, mesma mensagem)
  AS->>AS: assina com a chave ACTIVE (kid)
  AS-->>B: access_token (tid, plan, roles) + id_token + refresh_token
  Note over B,AS: Reapresentar o mesmo code → invalid_grant<br/>e os tokens emitidos com ele são invalidados
```

Usuário em mais de um tenant precisa mandar `tenant`. Sem ele, a troca do code falha. Trocar de tenant exige uma nova autorização (decisão Q1).

## 2. Refresh token com rotação (SPA)

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser (SPA)
  participant AS as auth-server
  participant DB as authdb

  B->>AS: POST /oauth2/token grant_type=refresh_token<br/>client_id=tenanthub-spa, refresh_token=RT1
  AS->>AS: PublicClientRefreshTokenAuthentication:<br/>cliente público registrado com grant refresh_token?
  AS->>DB: busca autorização por RT1<br/>(RT1 pertence a este client_id? senão invalid_grant)
  AS->>DB: membership ainda existe? (membro removido → invalid_grant)
  AS->>DB: substitui RT1 por RT2 (reuseRefreshTokens=false)
  AS-->>B: novo access_token + RT2
  AS->>DB: INSERT hash(RT1) em refresh_token_history (PK = compare-and-set)
  participant X as Atacante (copiou RT1)
  X->>AS: POST /oauth2/token refresh_token=RT1 (reuso)
  AS->>DB: hash(RT1) não está em nenhuma autorização, mas está no histórico → família F
  AS->>DB: DELETE autorização F (RT2, access e id token registrados)
  AS->>DB: security_events: TOKEN_REUSE_DETECTED
  AS-->>X: 400 invalid_grant
  B->>AS: POST /oauth2/token refresh_token=RT2
  AS-->>B: 400 invalid_grant (família revogada: o usuário faz login de novo)
```

Se dois requests usam o mesmo RT ao mesmo tempo, os dois passam pela rotação, mas só um consegue inserir o hash no histórico. O outro detecta o reuso e revoga a família. Access tokens JWT já emitidos continuam válidos até expirar, no máximo 5 min (R-RES-03).

O Spring Authorization Server não emite refresh token para cliente público. O TenantHub emite, como o RFC 9700 §4.14.2 permite quando há rotação. Para isso tem um gerador de refresh token próprio e um conversor + provider que autenticam o cliente público no grant `refresh_token` (`token/PublicClientRefreshTokenAuthentication.java`).

## 2.1 Login com MFA (TOTP)

```mermaid
sequenceDiagram
  autonumber
  participant B as Browser
  participant AS as auth-server
  participant DB as authdb

  B->>AS: GET /oauth2/authorize (sem sessão)
  AS-->>B: 302 /login (pedido salvo na sessão)
  B->>AS: POST /login (senha, _csrf) [rate limit por IP]
  AS->>DB: conta bloqueada? (locked_until) → mesma mensagem de credencial errada
  AS->>DB: Argon2id ok; mfa_enabled = true
  AS-->>B: 302 /mfa (sessão = MfaPendingAuthentication, "anônima")
  B->>AS: GET /oauth2/authorize (tentativa de pular o 2º fator)
  AS-->>B: 302 /mfa
  B->>AS: POST /mfa code=123456 (_csrf)
  AS->>DB: decifra o segredo (KEK); confere o passo atual ±1
  AS->>DB: UPDATE mfa_last_step se passo > último (replay → recusa)
  AS->>AS: troca o id de sessão; restaura a autenticação completa
  AS->>DB: zera failed_attempts; LOGIN_SUCCESS
  AS-->>B: 302 de volta ao /oauth2/authorize salvo → code (fluxo 1)
  Note over B,AS: Código errado: /mfa?error. Com 3 erros a sessão parcial cai.<br/>Todo erro conta no bloqueio da conta (5 → 1 min, dobrando até 30 min).
```

Cadastro: `POST /api/me/mfa/enrollment` (exige a senha) devolve o segredo e o `otpauth://`. `POST /api/me/mfa/activation` com um código válido ativa o MFA e devolve 10 códigos de recuperação, mostrados uma única vez. `DELETE /api/me/mfa` exige senha e código.

## 3. Client Credentials (integração M2M)

```mermaid
sequenceDiagram
  autonumber
  participant I as Integração
  participant AS as auth-server
  participant DB as authdb

  I->>AS: POST /oauth2/token grant_type=client_credentials&scope=projects:read<br/>Authorization: Basic acme-integration:segredo
  AS->>DB: cliente + hash Argon2id do segredo (errado → 401 invalid_client)
  AS->>AS: escopo pedido ⊆ escopos do cliente? (senão invalid_scope)
  AS->>DB: tenant do cliente (settings.client.tenanthub.tenant-id) → plano
  AS-->>I: access_token sub=acme-integration, tid, plan, scope (sem roles, sem refresh)
```

## 4. Rotação de chaves e JWKS

```mermaid
sequenceDiagram
  autonumber
  participant J as KeyRotationJob (cada instância)
  participant AS as auth-server
  participant DB as signing_keys
  participant RS as Resource server (gateway/core)

  J->>DB: pg_advisory_xact_lock (serializa entre instâncias)
  J->>DB: ACTIVE criada há mais de rotation-interval (30 d)?
  alt venceu
    J->>DB: ACTIVE → RETIRED (retired_at=agora)
    J->>DB: INSERT nova ACTIVE (JWK cifrado AES-256-GCM, AAD=kid)
  end
  J->>DB: DELETE RETIRED com retired_at < agora − retention (1 d)
  RS->>AS: GET /oauth2/jwks
  AS-->>RS: ACTIVE + RETIRED (só parte pública)
  Note over RS: token com kid desconhecido → RS rebusca o JWKS<br/>token de chave já removida → 401
```

Para rotação de emergência existe `SigningKeyStore.rotate()`. Ele aposenta a chave na hora, mas ela continua no JWKS até sair da retenção. Para invalidar imediatamente os tokens que ela assinou, é preciso chamar também `purgeRetiredBefore(agora)`.
