#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

failed=0
while IFS= read -r -d '' file; do
  case "$file" in
    Tools/private/*|Tools/mitmproxy-ca/*|*.p12|*session-token.txt|*account-auth.json|*eclipse-key-token.txt|*recovery-*.bin)
      echo "Private file staged: $file"
      failed=1
      ;;
  esac
done < <(git ls-files -z)

if git grep --cached -n -I -E '([0-9a-fA-F]{192,}|eyJ[A-Za-z0-9_-]{100,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|/Users/)' -- . ':(exclude)Scripts/check-secrets.sh'; then
  echo "Potential credential or personal path found in staged content."
  failed=1
fi

if [[ "$failed" -ne 0 ]]; then
  echo "Secret review failed. Remove the flagged content before committing."
  exit 1
fi
echo "Staged-secret review passed."
