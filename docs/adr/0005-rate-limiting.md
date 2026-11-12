# ADR-0005: Rate limiting distribuído por tenant e plano no gateway (Bucket4j + Redis)

- **Status:** Aceito
- **Data:** 2026-11-12
- **Ameaças relacionadas:** D-01, D-03, D-05, T-07 ([threat-model.md](../threat-model.md))

## Contexto

Os planos (Free, Pro, Enterprise) têm cotas diferentes, e um tenant ruidoso não pode degradar os outros. O critério de aceite é que o plano Free seja limitado corretamente **sob carga concorrente com várias instâncias do gateway**.

## Decisões

| Tema | Decisão | Por quê |
|---|---|---|
| Onde | Gateway (Spring Cloud Gateway), depois da autenticação | O plano vem do claim `plan` do JWT validado. Nada de header ou parâmetro que o cliente controle (T-07). |
| Chave do balde | `tenant:<tid>` | A cota é contratual por tenant: usuários, client_credentials e API keys do mesmo tenant dividem o balde. |
| Algoritmo | Bucket4j, janela fixa de 1 min (`refillIntervally`) | É exatamente o que `w=60` anuncia, e o cliente consegue prever o reset. Custo aceito: até 2× a cota na virada da janela. Para suavizar, trocar por `refillGreedy`. |
| Estado | Redis, com o proxy CAS do Bucket4j (Lettuce) | O compare-and-swap no Redis torna o limite global entre instâncias, sem lock distribuído. |
| Plano desconhecido | Cai no FREE | Falha para o lado mais restritivo. |
| Limite por IP | 600/min por IP, **antes** da autenticação | Barra enxurrada de JWTs ou API keys inválidos sem validar assinatura nem chamar o auth-server (D-03). O IP vem da conexão. |
| Redis fora | **fail-open com limite local por instância** (Q2), após 200 ms | A API continua de pé. O limite efetivo vira N × cota até o Redis voltar, e o evento fica registrado em log (`WARN`). |

### Headers

Seguimos o draft IETF *RateLimit header fields for HTTP* (draft-ietf-httpapi-ratelimit-headers), que define os campos `RateLimit-Policy` e `RateLimit`:

```
RateLimit-Policy: "free";q=60;w=60     # cota de 60 por janela de 60 s
RateLimit: "free";r=12;t=41            # restam 12; a janela reinicia em 41 s
Retry-After: 41                        # só no 429
```

Os headers antigos `X-RateLimit-*` não são padrão, e o par `RateLimit-Limit/Remaining/Reset` das primeiras versões do draft foi substituído por estes. Expostos via CORS para a SPA.

## Como é provado

| Teste | O que prova |
|---|---|
| `MultiInstanceRateLimitIT` (**critério de aceite**) | 3 instâncias do gateway, um Redis, 60 requisições simultâneas do mesmo tenant FREE (5/min): **exatamente 5** recebem 200 e 55 recebem 429. Mutação: sem o Redis, passam 15 (5 por instância) e o teste falha. |
| `RateLimitIT` | sequência 200×5 → 429 com `RateLimit-Policy`, `RateLimit` e `Retry-After`; tenants independentes; credenciais diferentes do mesmo tenant dividem a cota; plano desconhecido vira FREE |
| `RedisOutageIT` | com o Redis parado, a API responde e aplica o limite local, sem travar (timeout curto) |
| `infra/smoke-gateway.sh` | na stack real, o 61º request do tenant Free (60/min) recebe 429 |

## Consequências

- O Redis passa a fazer parte do caminho de cada request: uma ida e volta com CAS. Mitigação: timeout de 200 ms e fallback local.
- Escalar o gateway horizontalmente não muda as cotas.
- Mudança de plano vale no próximo token (≤ 5 min), porque o plano viaja no JWT. A chave do balde inclui a cota, então o upgrade começa com um balde novo.
