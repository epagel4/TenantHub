#!/usr/bin/env bash
# DAST: OWASP ZAP contra a stack do compose (já de pé), com um token real de OWNER.
# Sai com erro se o ZAP encontrar risco ALTO. Relatórios: build/zap/zap-report.{html,json}
set -euo pipefail
cd "$(dirname "$0")/.."
source infra/lib/oauth.sh
ZAP_IMAGE=${ZAP_IMAGE:-zaproxy/zap-stable:2.16.1}

mkdir -p build/zap && chmod 777 build/zap
token=$(user_tokens alice@acme.test acme | field access_token)
# Replacer pela linha de comando: no Automation Framework 2.16 o job "replacer" não se aplica ao requestor.
set +e
docker run --rm --network tenanthub_default \
  -v "$PWD/infra/zap:/zap/wrk/plan:ro" -v "$PWD/build/zap:/zap/wrk/out" "$ZAP_IMAGE" \
  zap.sh -cmd \
  -config "replacer.full_list(0).description=bearer" -config "replacer.full_list(0).enabled=true" \
  -config "replacer.full_list(0).matchtype=REQ_HEADER" -config "replacer.full_list(0).matchstr=Authorization" \
  -config "replacer.full_list(0).regex=false" -config "replacer.full_list(0).replacement=Bearer $token" \
  -autorun /zap/wrk/plan/plan.yaml
rc=$?
set -e
# exitStatus do plano: 1 = alerta ALTO (falha), 2 = só MÉDIO ou menor (passa, com aviso), 0 = limpo
case $rc in
  0) echo "✔ ZAP: nenhum alerta médio ou alto" ;;
  2) echo "⚠ ZAP: alertas médios (não bloqueiam); ver build/zap/zap-report.html" ;;
  *) echo "✘ ZAP: alerta de risco ALTO ou erro no plano (exit $rc)"; exit 1 ;;
esac
