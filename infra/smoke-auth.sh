#!/usr/bin/env bash
# Smoke test do auth-server rodando no compose: discovery, client_credentials e Authorization Code + PKCE
# (login com CSRF → authorize → token → refresh). Uso: infra/smoke-auth.sh  (stack já de pé)
set -euo pipefail
AS=${AS:-http://localhost:9000}
PASSWORD=${DEMO_PASSWORD:-tenanthub-demo}
M2M_SECRET=${DEMO_M2M_SECRET:-acme-integration-dev-secret}
REDIRECT=http://127.0.0.1:5173/callback
JAR=$(mktemp); trap 'rm -f "$JAR"' EXIT

claims() { python3 -c 'import sys,json,base64;p=sys.argv[1].split(".")[1];print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))))' "$1"; }
field() { python3 -c 'import sys,json;print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
ok() { echo "✔ $*"; }

issuer=$(curl -fsS "$AS/.well-known/openid-configuration" | field issuer)
[ "$issuer" = "$AS" ] && ok "discovery: issuer $issuer"

m2m=$(curl -fsS -u "acme-integration:$M2M_SECRET" -d grant_type=client_credentials -d scope=projects:read "$AS/oauth2/token" | field access_token)
claims "$m2m" | grep -q '"plan": "PRO"' && ok "client_credentials: $(claims "$m2m")"

verifier=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=\n')
csrf=$(curl -fsS -c "$JAR" -b "$JAR" "$AS/login" | sed -n 's/.*name="_csrf" type="hidden" value="\([^"]*\)".*/\1/p')
curl -fsS -o /dev/null -c "$JAR" -b "$JAR" --data-urlencode "username=alice@acme.test" --data-urlencode "password=$PASSWORD" -d "_csrf=$csrf" "$AS/login"
location=$(curl -sS -o /dev/null -w '%{redirect_url}' -c "$JAR" -b "$JAR" -G "$AS/oauth2/authorize" \
  -d response_type=code -d client_id=tenanthub-spa --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode "scope=openid profile" -d state=smoke -d tenant=acme -d code_challenge="$challenge" -d code_challenge_method=S256)
code=$(python3 -c 'import sys,urllib.parse as u;print(u.parse_qs(u.urlparse(sys.argv[1]).query)["code"][0])' "$location")
ok "authorize: code recebido em $REDIRECT"

tokens=$(curl -fsS -d grant_type=authorization_code -d client_id=tenanthub-spa -d "code=$code" \
  --data-urlencode "redirect_uri=$REDIRECT" -d "code_verifier=$verifier" "$AS/oauth2/token")
rt1=$(echo "$tokens" | field refresh_token)
ok "token: $(claims "$(echo "$tokens" | field access_token)")"

rt2=$(curl -fsS -d grant_type=refresh_token -d client_id=tenanthub-spa -d "refresh_token=$rt1" "$AS/oauth2/token" | field refresh_token)
[ "$rt2" != "$rt1" ] && ok "refresh: token rotacionado"
status=$(curl -sS -o /dev/null -w '%{http_code}' -d grant_type=refresh_token -d client_id=tenanthub-spa -d "refresh_token=$rt1" "$AS/oauth2/token")
[ "$status" = 400 ] && ok "refresh: token antigo rejeitado (400)"
