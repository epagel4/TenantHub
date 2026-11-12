#!/usr/bin/env bash
# Smoke test de governança pela borda (:8000): SSRF recusado, auditoria com cadeia válida, LGPD.
# Uso: infra/smoke-governance.sh  (stack já de pé)
set -euo pipefail
source "$(dirname "$0")/lib/oauth.sh"
GW=${GW:-http://localhost:8000}

alice=$(user_tokens alice@acme.test acme | field access_token)
bob=$(user_tokens bob@acme.test acme | field access_token)
api() { curl -sS -o /tmp/th-body -w '%{http_code}' -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -X "$2" ${4:+-d "$4"} "$GW$3"; }

[ "$(api "$alice" POST /api/webhooks '{"url":"https://169.254.169.254/latest/meta-data/","events":["task.created"]}')" = 400 ] \
  && ok "webhook para o metadata da nuvem recusado: $(python3 -c 'import json;print(json.load(open("/tmp/th-body"))["detail"])')"
[ "$(api "$alice" POST /api/webhooks '{"url":"http://example.com/hook","events":["task.created"]}')" = 400 ] && ok "webhook sem https recusado"

api "$bob" POST /api/projects '{"name":"tentativa"}' >/dev/null   # MEMBER: negado, mas auditado
[ "$(api "$alice" GET '/api/audit-events?size=5')" = 200 ] && grep -q '"outcome":"DENIED"' /tmp/th-body && ok "auditoria registra a tentativa negada do MEMBER"
api "$alice" GET /api/audit-events/verification >/dev/null && grep -q '"valid":true' /tmp/th-body && ok "cadeia de hash da auditoria íntegra: $(cat /tmp/th-body)"
[ "$(api "$bob" GET /api/audit-events)" = 403 ] && ok "MEMBER não lê a auditoria (403)"

[ "$(api "$bob" GET /api/privacy/me/export)" = 200 ] && ok "LGPD: exportação do conteúdo do titular no tenant (core)"
[ "$(api "$bob" GET /api/account/export)" = 200 ] && grep -q bob@acme.test /tmp/th-body && ok "LGPD: exportação da identidade (auth-server)"
[ "$(api "$alice" DELETE /api/account '{"password":"'"$DEMO_PASSWORD"'"}')" = 409 ] && ok "LGPD: único OWNER não elimina a conta antes de transferir o tenant (409)"
rm -f /tmp/th-body
