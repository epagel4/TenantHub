# ADR-0004: API keys guardadas como Argon2id no auth-server e trocadas por JWT no gateway

- **Status:** Aceito
- **Data:** 2026-11-12
- **Ameaças relacionadas:** S-05, E-03, D-03, S-07 ([threat-model.md](../threat-model.md))

## Contexto

Integrações simples (scripts, CI, ferramentas no-code) precisam de uma credencial estática, sem fluxo OAuth. Requisitos: prefixo identificável, só o hash armazenado (Argon2), revogável e com escopos. A decisão Q3 diz que o core-service só conhece JWT.

## Decisões

### Formato

`th_live_<id>_<segredo>`, em base32 minúsculo:

- **prefixo fixo `th_live_`**: GitHub secret scanning, gitleaks e trufflehog podem achar a chave vazada num commit ou log, com uma regex sem falso positivo;
- **`id` (12 caracteres, público)**: chave primária da busca. Sem ele, validar exigiria rodar Argon2 contra todas as chaves. Também serve para exibição e revogação;
- **segredo (52 caracteres, 256 bits)**: guardado só como `{argon2}…` (Argon2id, parâmetros do Spring Security 5.8+). Ele aparece **uma única vez**, na resposta de criação.

### Armazenamento: por que Argon2 e não SHA-256

| Opção | A favor | Contra |
|---|---|---|
| SHA-256 | verificação em microssegundos | contra um dump, cada hash cai no tempo de um SHA |
| HMAC com pepper | rápido; dump sozinho não basta | o pepper vira mais um segredo de longa duração para proteger |
| **Argon2id** | dump inútil mesmo com o código | ~50 ms de CPU e memória por verificação: vira vetor de DoS se cada request verificar |

Escolhemos Argon2id, como pedido, e **tiramos a verificação do caminho de cada request**, que era o problema da última linha:

1. O formato errado é recusado sem tocar no banco.
2. Um `id` inexistente é recusado sem rodar Argon2.
3. A verificação só acontece no **exchange** (abaixo). Depois disso, o gateway guarda o token resultante em cache, indexado pelo SHA-256 da chave.
4. Chave recusada fica em cache negativo por 30 s, e o gateway limita por IP antes de tudo.

(Os refresh tokens usam SHA-256 de propósito: são aleatórios, de vida curta, e consultados a cada rotação. Ver `HashingAuthorizationService`.)

### Onde a chave é validada: grant OAuth2 próprio

```mermaid
sequenceDiagram
  autonumber
  participant I as Integração
  participant G as gateway
  participant AS as auth-server
  participant C as core-service
  I->>G: GET /api/projects<br/>X-API-Key: th_live_…
  alt token em cache (SHA-256 da chave, ≤ 60 s)
    G->>G: usa o JWT do cache
  else
    G->>AS: POST /oauth2/token (Basic tenanthub-gateway)<br/>grant_type=urn:tenanthub:params:oauth:grant-type:api-key&api_key=…
    AS->>AS: formato → id → revogada/expirada? → Argon2id
    AS-->>G: access_token (sub=apikey:<id>, tid, plan, scope = escopos da chave, 5 min)
  end
  G->>C: Authorization: Bearer <JWT> (sem X-API-Key)
  C->>C: valida o JWT como qualquer outro (mesmo emissor e JWKS)
```

Alternativas consideradas:

- **Gateway consulta o banco de chaves direto**: dá ao gateway acesso ao authdb e obriga o gateway a assinar um JWT próprio (segundo emissor no core, `JwtIssuerAuthenticationManagerResolver`, mais uma chave para rotacionar).
- **Core valida a chave**: espalha o Argon2 e o acesso a dados de identidade para o resource server.

O grant próprio mantém a regra "**um emissor, um JWKS**". Só o cliente `tenanthub-gateway` tem o grant registrado (os outros recebem `unauthorized_client`). O token tem exatamente os escopos da chave, sem `roles`, então o core o trata como integração (`TenantPrincipal.Kind.CLIENT`).

### Escopos e governança

- Os escopos possíveis são `projects:read` e `projects:write`. Nenhum dá exclusão nem administração (E-03, `ClientScope`).
- Criar, listar e revogar chaves é `API_KEY_*` (ADMIN/OWNER), aparece na matriz do README, e o token de uma integração nunca gerencia chaves.
- `last_used_at` é atualizado no máximo uma vez por minuto. Expiração opcional (até 365 dias).

## Consequências

- **Latência de revogação: até 60 s** (o TTL do cache do gateway, configurável), somados aos até 5 min do JWT que já estiver com a integração. Com `api-key-cache-ttl` menor, a revogação fica mais rápida e o auth-server recebe mais exchanges.
- Token emitido pelo grant de API key não vira `OAuth2Authorization` persistida (comentário `shortcut:` no código). Para revogação imediata de tokens já emitidos, seria preciso persistir e o core passar a usar introspection.
- O cache do gateway é por instância: com N instâncias, uma chave nova gera até N exchanges.
