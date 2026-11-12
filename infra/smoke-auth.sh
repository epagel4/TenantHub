#!/usr/bin/env bash
# Smoke test do auth-server rodando no compose: discovery, client_credentials e Authorization Code + PKCE
# (login com CSRF → authorize → token → refresh). Uso: infra/smoke-auth.sh  (stack já de pé)
set -euo pipefail
source "$(dirname "$0")/lib/oauth.sh"

issuer=$(curl -fsS "$AS/.well-known/openid-configuration" | field issuer)
[ "$issuer" = "$AS" ] && ok "discovery: issuer $issuer"

m2m=$(m2m_token projects:read)
claims "$m2m" | grep -q '"plan": "PRO"' && ok "client_credentials: $(claims "$m2m")"

tokens=$(user_tokens alice@acme.test acme)
rt1=$(echo "$tokens" | field refresh_token)
ok "authorization_code + PKCE: $(claims "$(echo "$tokens" | field access_token)")"

rt2=$(curl -fsS -d grant_type=refresh_token -d client_id=tenanthub-spa -d "refresh_token=$rt1" "$AS/oauth2/token" | field refresh_token)
[ "$rt2" != "$rt1" ] && ok "refresh: token rotacionado"
status=$(curl -sS -o /dev/null -w '%{http_code}' -d grant_type=refresh_token -d client_id=tenanthub-spa -d "refresh_token=$rt1" "$AS/oauth2/token")
[ "$status" = 400 ] && ok "refresh: token antigo rejeitado (400)"
status=$(curl -sS -o /dev/null -w '%{http_code}' -d grant_type=refresh_token -d client_id=tenanthub-spa -d "refresh_token=$rt2" "$AS/oauth2/token")
[ "$status" = 400 ] && ok "refresh: o reuso revogou a família inteira (RT2 também → 400)"

# API de membros (o auth-server é resource server da própria API)
alice=$(echo "$tokens" | field access_token)
curl -fsS -H "Authorization: Bearer $alice" "$AS/api/members" | grep -q bob@acme.test && ok "membros: OWNER lista os membros do acme"
bob=$(user_tokens bob@acme.test acme | field access_token)
status=$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $bob" -H 'Content-Type: application/json' \
  -d '{"email":"carol@globex.test","role":"VIEWER"}' "$AS/api/members")
[ "$status" = 403 ] && ok "membros: MEMBER não adiciona membro (403)"
