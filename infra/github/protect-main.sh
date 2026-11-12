#!/usr/bin/env bash
# Torna os 4 jobs do CI obrigatórios para merge na main (branch protection). Rode uma vez depois de
# publicar o repositório: infra/github/protect-main.sh <owner>/<repo>   (requer gh autenticado como admin)
set -euo pipefail
repo=${1:?uso: $0 <owner>/<repo>}
gh api -X PUT "repos/$repo/branches/main/protection" --input - <<JSON
{
  "required_status_checks": {
    "strict": true,
    "contexts": ["build + testes + SAST", "SCA (Dependency-Check)", "Imagens + Trivy", "DAST (ZAP)"]
  },
  "enforce_admins": true,
  "required_pull_request_reviews": { "required_approving_review_count": 1, "dismiss_stale_reviews": true },
  "restrictions": null,
  "allow_force_pushes": false,
  "allow_deletions": false
}
JSON
echo "✔ main protegida em $repo: merge só com os 4 checks verdes e 1 aprovação"
