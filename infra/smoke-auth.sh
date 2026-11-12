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
