#!/usr/bin/env bash
# Scan das imagens dos serviços com Trivy: vulnerabilidades HIGH/CRITICAL com correção disponível e
# segredos embutidos. Falha (exit 1) se achar algo fora do .trivyignore (que tem justificativa e expiração).
# Relatórios: build/trivy/<serviço>.{txt,sarif}. Uso: infra/trivy.sh  (imagens já construídas pelo compose)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
TRIVY_IMAGE=${TRIVY_IMAGE:-aquasec/trivy:0.76.1}
mkdir -p build/trivy
trivy() {
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "${TRIVY_CACHE:-tenanthub-trivy-cache}:/root/.cache" \
    -v "$PWD/.trivyignore:/.trivyignore:ro" -v "$PWD/build/trivy:/out" "$TRIVY_IMAGE" image --quiet \
    --scanners vuln,secret --severity HIGH,CRITICAL --ignore-unfixed --ignorefile /.trivyignore "$@"
}
failed=0
for svc in auth-server core-service gateway; do
  trivy --format sarif --output "/out/${svc}.sarif" "tenanthub-${svc}:latest"
  if trivy --format table --output "/out/${svc}.txt" --exit-code 1 "tenanthub-${svc}:latest"; then
    echo "✔ trivy ${svc}: nenhuma vulnerabilidade HIGH/CRITICAL corrigível"
  else
    echo "✘ trivy ${svc}:"; cat "build/trivy/${svc}.txt"; failed=1
  fi
done
exit $failed
