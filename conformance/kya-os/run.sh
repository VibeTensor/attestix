#!/usr/bin/env bash
# Run the KYA-OS conformance vectors against an Attestix install.
#
#   ATTESTIX_SPEC="attestix==0.5.1" LABEL=0.5.1 OUT=./out bash run.sh
#   ATTESTIX_SPEC="/wheels/*.whl"   LABEL=branch OUT=./out bash run.sh
#
# Needs node 22, git, curl. Designed for a throwaway container (node:22).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
KYAOS_COMMIT="${KYAOS_COMMIT:-554c2ce52091b8f93f88d9071e83ab05b6f06660}"
OUT="$(mkdir -p "${OUT:-$HERE/out}" && cd "${OUT:-$HERE/out}" && pwd)"
WORK="$(mktemp -d)"

git clone -q https://github.com/decentralized-identity/kya-os-mcp.git "$WORK/kya"
git -C "$WORK/kya" checkout -q "$KYAOS_COMMIT"
(cd "$WORK/kya" && corepack enable >/dev/null 2>&1 && pnpm install --frozen-lockfile --silent --config.strict-dep-builds=false)

command -v uv >/dev/null || { curl -LsSf https://astral.sh/uv/install.sh | sh >/dev/null; export PATH="$HOME/.local/bin:$PATH"; }
uv venv -q -p 3.12 "$WORK/py"
# shellcheck disable=SC2086
uv pip install -q -p "$WORK/py" $ATTESTIX_SPEC

cp "$HERE/attestix-adapter.ts" "$WORK/kya/conformance/attestix-adapter.ts"
cd "$WORK/kya"
for tier in core all; do
  ATTESTIX_PYTHON="$WORK/py/bin/python" ATTESTIX_BRIDGE="$HERE/bridge.py" ATTESTIX_LABEL="$LABEL" \
  KYAOS_TIER="$tier" KYAOS_OUT="$OUT/report-$LABEL-$tier.json" \
    npx tsx conformance/attestix-adapter.ts
done
"$WORK/py/bin/python" "$HERE/issuer_check.py" "$WORK/kya" "$OUT/issuer-$LABEL.json"
rm -rf "$WORK"
