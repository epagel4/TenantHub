#!/usr/bin/env bash
# Smoke test do core-service com tokens reais do auth-server. O core não publica porta no host (P2),
# então as chamadas saem de um container curl na rede do compose. Uso: infra/smoke-core.sh
set -euo pipefail
source "$(dirname "$0")/lib/oauth.sh"
CORE=http://core-service:8080

# core <token> <método> <path> [json]  → "status corpo"
core() {
  local args=(-sS -w '\n%{http_code}' -X "$2" -H "Authorization: Bearer $1")
  [ $# -ge 4 ] && args+=(-H 'Content-Type: application/json' -d "$4")
  docker run --rm --network tenanthub_default curlimages/curl:8.11.1 "${args[@]}" "$CORE$3"
}
expect() { local out; out=$(core "${@:2}"); [ "$(tail -n1 <<<"$out")" = "$1" ] || { echo "✘ $2 $3 → $(tail -n1 <<<"$out") (esperado $1)"; exit 1; }; sed '$d' <<<"$out"; }

alice=$(user_tokens alice@acme.test acme | field access_token)
bob_acme=$(user_tokens bob@acme.test acme | field access_token)
carol=$(user_tokens carol@globex.test globex | field access_token)
m2m_read=$(m2m_token projects:read)

project=$(expect 201 "$alice" POST /api/projects '{"name":"Roadmap"}' | field id)
ok "OWNER alice cria projeto $project"
expect 201 "$bob_acme" POST "/api/projects/$project/tasks" '{"title":"Escrever ADR"}' >/dev/null && ok "MEMBER bob cria tarefa"
expect 403 "$bob_acme" DELETE "/api/projects/$project" >/dev/null && ok "MEMBER bob não apaga projeto (403)"
expect 200 "$m2m_read" GET "/api/projects/$project" >/dev/null && ok "integração projects:read lê o projeto"
expect 403 "$m2m_read" POST /api/projects '{"name":"x"}' >/dev/null && ok "integração projects:read não cria (403)"
expect 404 "$carol" GET "/api/projects/$project" >/dev/null && ok "OWNER do globex não enxerga projeto do acme (404)"
expect 401 "forjado" GET /api/me >/dev/null && ok "token inválido → 401"
comment=$(expect 201 "$bob_acme" POST "/api/tasks/$(expect 201 "$alice" POST "/api/projects/$project/tasks" '{"title":"ABAC"}' | field id)/comments" '{"body":"oi"}' | field id)
expect 200 "$bob_acme" PUT "/api/comments/$comment" '{"body":"corrigido"}' >/dev/null && ok "ABAC: autor edita o próprio comentário"
expect 403 "$alice" PUT "/api/comments/$comment" '{"body":"x"}' >/dev/null && ok "ABAC: OWNER não edita comentário alheio (403)"
expect 204 "$alice" DELETE "/api/comments/$comment" >/dev/null && ok "ABAC: OWNER modera (apaga) comentário alheio"
expect 204 "$alice" DELETE "/api/projects/$project" >/dev/null && ok "OWNER alice apaga o projeto"

# Anexo: metadados na API, bytes direto no S3 por URL pré-assinada (assinada para o endereço público)
project=$(expect 201 "$alice" POST /api/projects '{"name":"Anexos"}' | field id)
task=$(expect 201 "$alice" POST "/api/projects/$project/tasks" '{"title":"Com anexo"}' | field id)
file=$(mktemp); printf 'conteudo do anexo de teste' > "$file"; size=$(wc -c < "$file" | tr -d ' ')
upload=$(expect 201 "$bob_acme" POST "/api/tasks/$task/attachments" "{\"filename\":\"nota.txt\",\"contentType\":\"text/plain\",\"size\":$size}")
url=$(echo "$upload" | field url)
[ "$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: text/plain' --data-binary @"$file" "$url")" = 200 ] && ok "upload direto no S3 pela URL pré-assinada"
[ "$(curl -sS -o /dev/null -w '%{http_code}' -X PUT -H 'Content-Type: text/html' --data-binary @"$file" "$url")" = 403 ] && ok "upload com Content-Type diferente do assinado → 403"
id=$(python3 -c 'import sys,json;print(json.loads(sys.argv[1])["attachment"]["id"])' "$upload")
download=$(expect 200 "$m2m_read" GET "/api/attachments/$id/download" | field url)
[ "$(curl -fsS "$download")" = "$(cat "$file")" ] && ok "download pela URL pré-assinada devolve o mesmo conteúdo"
expect 404 "$carol" GET "/api/attachments/$id/download" >/dev/null && ok "outro tenant não obtém URL do anexo (404)"
expect 204 "$alice" DELETE "/api/projects/$project" >/dev/null
rm -f "$file"
