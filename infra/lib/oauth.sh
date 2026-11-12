# shellcheck shell=bash
# Funções compartilhadas pelos smoke tests. Requer: curl, openssl, python3.
AS=${AS:-http://localhost:9000}
DEMO_PASSWORD=${DEMO_PASSWORD:-tenanthub-demo}
DEMO_M2M_SECRET=${DEMO_M2M_SECRET:-acme-integration-dev-secret}
REDIRECT=http://127.0.0.1:5173/callback

claims() { python3 -c 'import sys,json,base64;p=sys.argv[1].split(".")[1];print(json.dumps(json.loads(base64.urlsafe_b64decode(p+"="*(-len(p)%4)))))' "$1"; }
field() { python3 -c 'import sys,json;print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
ok() { echo "✔ $*"; }

# m2m_token <scope...>  → access token do cliente acme-integration
m2m_token() {
  curl -fsS -u "acme-integration:$DEMO_M2M_SECRET" -d grant_type=client_credentials --data-urlencode "scope=$*" "$AS/oauth2/token" | field access_token
}

# user_tokens <email> <tenant>  → JSON da resposta do /oauth2/token (fluxo PKCE completo)
user_tokens() {
  local jar verifier challenge csrf location code
  jar=$(mktemp)
  verifier=$(openssl rand -base64 48 | tr '+/' '-_' | tr -d '=\n')
  challenge=$(printf %s "$verifier" | openssl dgst -sha256 -binary | openssl base64 | tr '+/' '-_' | tr -d '=\n')
  csrf=$(curl -fsS -c "$jar" -b "$jar" "$AS/login" | sed -n 's/.*name="_csrf" type="hidden" value="\([^"]*\)".*/\1/p')
  curl -fsS -o /dev/null -c "$jar" -b "$jar" --data-urlencode "username=$1" --data-urlencode "password=$DEMO_PASSWORD" -d "_csrf=$csrf" "$AS/login"
  location=$(curl -sS -o /dev/null -w '%{redirect_url}' -c "$jar" -b "$jar" -G "$AS/oauth2/authorize" \
    -d response_type=code -d client_id=tenanthub-spa --data-urlencode "redirect_uri=$REDIRECT" \
    --data-urlencode "scope=openid profile" -d state=smoke -d "tenant=$2" -d code_challenge="$challenge" -d code_challenge_method=S256)
  rm -f "$jar"
  code=$(python3 -c 'import sys,urllib.parse as u;print(u.parse_qs(u.urlparse(sys.argv[1]).query)["code"][0])' "$location")
  curl -fsS -d grant_type=authorization_code -d client_id=tenanthub-spa -d "code=$code" \
    --data-urlencode "redirect_uri=$REDIRECT" -d "code_verifier=$verifier" "$AS/oauth2/token"
}
