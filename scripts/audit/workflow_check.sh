#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

for tool in actionlint shellcheck jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "SKIP: $tool missing on this host (CI enforces it)" >&2
    exit 77
  fi
done

# actionlint 1.7.12 predates GitHub's documented concurrency.queue field.
actionlint -color -ignore 'unexpected key "queue" for "concurrency" section'
bash scripts/audit/release_gate_test.sh
