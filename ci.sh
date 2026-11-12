#!/usr/bin/env bash
# Espelho local do .github/workflows/ci.yml: mesmos passos, na mesma ordem, com os mesmos critérios.
# Qualquer vulnerabilidade alta (SAST, SCA, imagem ou DAST) faz o script sair com erro.
set -euo pipefail
cd "$(dirname "$0")"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1/5 build, testes e SAST (Spotless, JUnit/Testcontainers, SpotBugs + FindSecBugs)"
./gradlew build

step "2/5 SCA (OWASP Dependency-Check, CVSS >= 7)"
if [ -n "${NVD_API_KEY:-}" ]; then
  ./gradlew dependencyCheckAggregate
else
  echo "⚠ NVD_API_KEY ausente: SCA pulado localmente (no CI é obrigatório). O Trivy (passo 3) cobre os jars das imagens."
fi

step "3/5 imagens + Trivy"
docker compose build
infra/trivy.sh

step "4/5 ambiente + smoke tests"
docker compose up -d --wait
for s in smoke-auth smoke-core smoke-gateway smoke-governance; do infra/$s.sh; done

step "5/5 DAST (OWASP ZAP)"
infra/dast.sh

step "✔ pipeline local ok — relatórios em build/ (reports/spotbugs, dependency-check-report.*, trivy/, zap/)"
