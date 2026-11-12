#!/usr/bin/env bash
# Smoke test da borda (gateway em :8000): JWT de usuário, API key, headers RateLimit-* e o plano
# Free sendo limitado. Uso: infra/smoke-gateway.sh  (stack já de pé)
set -euo pipefail
source "$(dirname "$0")/lib/oauth.sh"
GW=${GW:-http://localhost:8000}

alice=$(user_tokens alice@acme.test acme | field access_token)
carol=$(user_tokens carol@globex.test globex | field access_token)

headers=$(curl -fsS -D - -o /dev/null -H "Authorization: Bearer $alice" "$GW/api/projects")
grep -qi '^ratelimit-policy: "pro";q=600;w=60' <<<"$headers" && ok "JWT pelo gateway; $(grep -i '^ratelimit:' <<<"$headers" | tr -d '\r')"
grep -qi '^x-request-id:' <<<"$headers" && ok "X-Request-Id devolvido para correlação"

key=$(curl -fsS -H "Authorization: Bearer $alice" -H 'Content-Type: application/json' \
  -d '{"name":"smoke","scopes":["projects:read","projects:write"]}' "$GW/api/api-keys" | field apiKey)
[[ "$key" == th_live_* ]] && ok "API key criada pelo gateway (rota para o auth-server): ${key:0:20}…"
status=$(curl -sS -o /dev/null -w '%{http_code}' -H "X-API-Key: $key" -H 'Content-Type: application/json' -d '{"name":"via API key"}' "$GW/api/projects")
[ "$status" = 201 ] && ok "integração com API key cria projeto (201)"
status=$(curl -sS -o /dev/null -w '%{http_code}' -H "X-API-Key: th_live_aaaaaaaaaaaa_$(printf 'a%.0s' {1..52})" "$GW/api/projects")
[ "$status" = 401 ] && ok "API key inválida → 401"

last=0
for _ in $(seq 1 61); do last=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $carol" "$GW/api/projects"); done
[ "$last" = 429 ] && ok "plano Free (globex, 60/min): 61ª requisição → 429"

curl -s -o /dev/null --max-time 2 http://localhost:8080/api/projects && { echo "✘ core-service exposto no host"; exit 1; } || ok "core-service não é acessível fora da rede interna"
