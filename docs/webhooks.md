# Webhooks: guia do receptor

O TenantHub envia `POST` JSON para a URL cadastrada em `POST /api/webhooks` (ADMIN/OWNER). Eventos disponíveis: `project.created`, `task.created` e `comment.created`.

## Requisição

```
POST /seu/endpoint
Content-Type: application/json
X-TenantHub-Event: task.created
X-TenantHub-Delivery: 3a91b7c2-…          ← id único da entrega: use para deduplicar
X-TenantHub-Timestamp: 1794511200         ← segundos Unix
X-TenantHub-Signature: v1=5f2c…            ← hex(HMAC-SHA256(segredo, timestamp + "." + corpo))

{"id":"…","type":"task.created","occurredAt":"2026-11-12T18:20:07Z","data":{"taskId":"…","projectId":"…","title":"…"}}
```

## Verificação (obrigatória)

1. Recuse se `|agora − X-TenantHub-Timestamp| > 300 s` (proteção contra replay).
2. Calcule `HMAC-SHA256` com a chave `whsec_…`, usando a string inteira como bytes UTF-8, sobre `timestamp + "." + corpo cru`, e compare com o valor de `v1=` **em tempo constante**.
3. Guarde o `X-TenantHub-Delivery` já processado: a entrega é *pelo menos uma vez*.

```python
import hmac, hashlib, time
def valid(secret: str, ts: str, body: bytes, header: str) -> bool:
    if abs(time.time() - int(ts)) > 300:
        return False
    mac = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("v1=" + mac, header)
```

O segredo aparece **uma única vez**, na resposta do cadastro. No TenantHub ele fica cifrado com AES-256-GCM sob a KEK do core-service.

## Entrega e retry

- **Sucesso:** resposta 2xx. Qualquer outra resposta, timeout (3 s para conectar, 5 s para responder) ou erro de rede conta como falha.
- **Retry:** backoff exponencial a partir de 10 s (10 s, 20 s, 40 s…, até 1 h), com jitter de ±20%, em até 8 tentativas. Depois disso a entrega fica `FAILED`.
- **Desativação:** depois de 3 entregas `FAILED` seguidas, o endpoint é desativado. O histórico fica em `GET /api/webhooks/{id}/deliveries`.
- **Redirects** (3xx) **não são seguidos** e contam como falha.
- **Fila:** as entregas de tenants diferentes saem em paralelo, com no máximo 4 conexões simultâneas por destino. Um receptor lento não atrasa os outros.

## Destinos aceitos (proteção contra SSRF)

O cadastro e **cada entrega** resolvem o host e recusam a URL se *qualquer* endereço for:

- loopback;
- rede privada (10/8, 172.16/12, 192.168/16, fc00::/7);
- link-local (169.254/16, metadata da nuvem, fe80::/10);
- CGNAT (100.64/10);
- 0/8, multicast ou reservado;
- IPv4 mapeado em IPv6.

Só `https://` é aceito, e a URL não pode ter credenciais embutidas. A conexão é aberta **no IP que acabou de ser validado** (o `DnsResolver` do cliente HTTP é o próprio guard), o que impede um DNS rebinding entre a checagem e o connect. Implementação: `SsrfGuard`; testes: `SsrfGuardTest` (28 formas de endereço interno) e `WebhookIT`.

Em desenvolvimento, `tenanthub.webhooks.allow-http` e `allowed-private-addresses` permitem um receptor local, sempre por opt-in explícito.
